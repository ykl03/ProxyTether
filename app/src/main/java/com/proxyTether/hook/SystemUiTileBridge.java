package com.proxyTether.hook;

import android.content.BroadcastReceiver;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.ComponentName;
import android.content.Context;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.Icon;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.service.quicksettings.Tile;
import android.util.Log;

import com.proxyTether.R;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.function.Supplier;

/** Experimental display bridge. No root calls, service binding, or click interception. */
final class SystemUiTileBridge {
    private static final String TAG = "ProxyTetherUI";
    private static final ComponentName TARGET = new ComponentName("com.proxyTether",
            "com.proxyTether.session.ShareTileService");
    private static final String HOST = "com.android.systemui.qs.external.CustomTile";
    private static final String VIVO = "com.vivo.systemuiplugin.android.systemui.qs.external.VivoCustomTile";
    private static final String PLUGIN_FACTORY = "com.android.systemui.shared.plugins.PluginInstance$PluginFactory";
    private static final long HOLD_MS = 1500L;
    private static final long WAIT_HINT_MS = 10_000L;

    private final ProxyTetherModule module;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Set<Class<?>> installed = new HashSet<>();
    private final Set<ClassLoader> scanned = Collections.newSetFromMap(new WeakHashMap<>());
    // Weak keys only. Observation values must not hold the tile instance.
    private final Map<Object, Observation> tiles = new WeakHashMap<>();

    private boolean renderWarning;

    SystemUiTileBridge(ProxyTetherModule module) { this.module = module; }

    void install(ClassLoader loader) {
        if (Build.VERSION.SDK_INT < 34) return;
        tryInstall(loader, HOST);
        tryInstall(loader, VIVO);
        try {
            Method load = Class.forName(PLUGIN_FACTORY, false, loader).getDeclaredMethod("createClassLoader");
            module.hook(load).intercept(chain -> {
                Object value = chain.proceed();
                if (value instanceof ClassLoader) tryVivo((ClassLoader) value);
                return value;
            });
        } catch (ReflectiveOperationException | RuntimeException | LinkageError error) {
            Log.i(TAG, "Vivo plugin loader hook unavailable");
        }
    }

    private synchronized void tryVivo(ClassLoader loader) {
        if (scanned.add(loader)) tryInstall(loader, VIVO);
    }

    private synchronized void tryInstall(ClassLoader loader, String name) {
        try {
            Class<?> type = Class.forName(name, false, loader);
            if (installed.contains(type)) return;
            Method update = null;
            for (Method method : type.getDeclaredMethods()) {
                Class<?>[] args = method.getParameterTypes();
                if ("handleUpdateState".equals(method.getName()) && args.length == 2
                        && args[1] == Object.class && args[0].getName().endsWith("$State")) {
                    update = method;
                    break;
                }
            }
            if (update == null) return;
            Render render = new Render(type, update.getParameterTypes()[0], VIVO.equals(name));
            module.hook(update).intercept(chain -> {
                Object result = chain.proceed();
                try { overlay(chain.getThisObject(), chain.getArg(0), render); }
                catch (ReflectiveOperationException | RuntimeException | LinkageError error) {
                    if (!renderWarning) {
                        renderWarning = true;
                        Log.w(TAG, "Tile overlay skipped", error);
                    }
                }
                return result;
            });
            installed.add(type);
            Log.i(TAG, "Installed tile display hook: " + name);
        } catch (ClassNotFoundException ignored) {
            // The host loader normally does not see the vendor plugin namespace.
        } catch (ReflectiveOperationException | RuntimeException | LinkageError error) {
            Log.w(TAG, "Unsupported tile interface: " + name, error);
        }
    }

    private static final String ACTION = "com.proxyTether.action.SYSTEMUI_TILE_RESULT";
    private static final String START_ACTION = "com.proxyTether.action.SYSTEMUI_TILE_START";
    private volatile boolean receiverRegistered;
    private final BroadcastReceiver receiver = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            if (intent == null) return;
            try {
                String id = TileCompletionPolicy.operation(intent.getStringExtra("ticket"), "pxt:");
                if (id == null) return;
                if (START_ACTION.equals(intent.getAction())) {
                    String target = intent.getStringExtra("target");
                    if ("open".equals(target) || "close".equals(target)) begin(id, target);
                    return;
                }
                if (!ACTION.equals(intent.getAction())) return;
                String text = intent.getStringExtra("result");
                if (text != null) publish(id, text, System.currentTimeMillis());
            } catch (RuntimeException | LinkageError ignored) { }
        }
    };

    private void register(Context context) {
        if (receiverRegistered || context == null) return;
        try {
            // Privileged sender permission plus a matching, random in-flight tile ticket.
            IntentFilter filter = new IntentFilter(ACTION);
            filter.addAction(START_ACTION);
            context.registerReceiver(receiver, filter,
                    "android.permission.STATUS_BAR_SERVICE", main, Context.RECEIVER_EXPORTED);
            receiverRegistered = true;
            Log.i(TAG, "Silent completion receiver registered");
        } catch (RuntimeException | LinkageError error) {
            Log.w(TAG, "Silent receiver unavailable", error);
        }
    }

    private void begin(String id, String target) {
        ArrayList<Entry> changed = new ArrayList<>();
        String pending = "open".equals(target) ? "正在开启共享…" : "正在关闭并清理…";
        synchronized (tiles) {
            for (Map.Entry<Object, Observation> e : tiles.entrySet()) {
                Object tile = e.getKey(); Observation o = e.getValue();
                if (tile == null) continue;
                o.id = id; o.pending = pending; o.started = System.currentTimeMillis();
                o.observedAt = SystemClock.elapsedRealtime(); o.showUntil = 0L;
                o.result = null; o.icon = null; o.iconState = null; o.supplier = null;
                changed.add(new Entry(tile, o));
            }
        }
        for (Entry e : changed) refresh(e.tile, e.o.render);
        if (!changed.isEmpty()) Log.i(TAG, "Observed root begin ticket=" + id);
    }

    private void publish(String id, String text, long when) {
        ArrayList<Entry> changed = new ArrayList<>();
        synchronized (tiles) {
            long age = System.currentTimeMillis() - when;
            if (age < 0 || age > 12_000L) return;
            for (Map.Entry<Object, Observation> e : tiles.entrySet()) {
                Object tile = e.getKey();
                Observation o = e.getValue();
                if (tile == null || o.result != null || !id.equals(o.id)) continue;
                TileCompletionPolicy.Result result = TileCompletionPolicy.match(o.pending, text, when - o.started);
                if (result == null) continue;
                o.result = result;
                o.showUntil = SystemClock.uptimeMillis() + HOLD_MS;
                changed.add(new Entry(tile, o));
            }
        }
        for (Entry e : changed) {
            refresh(e.tile, e.o.render);
            if (e.o.result.off) {
                java.lang.ref.WeakReference<Object> weak = new java.lang.ref.WeakReference<>(e.tile);
                main.postAtTime(() -> {
                    Object tile = weak.get();
                    if (tile != null) refresh(tile, e.o.render);
                }, e.o.showUntil);
            }
        }
        if (!changed.isEmpty()) Log.i(TAG, "Verified completion applied to ProxyTether render path");
    }

    private void overlay(Object instance, Object output, Render r) throws ReflectiveOperationException {
        if (!TARGET.equals(r.component.get(instance)) || r.user.getInt(instance) != 0) return;
        if (!receiverRegistered) {
            Context ctx = (Context) r.context.get(instance);
            main.post(() -> register(ctx == null ? null : ctx.getApplicationContext()));
        }
        Tile source = (Tile) r.tile.get(instance);
        String pending = source == null ? "" : string(source.getLabel());
        String id = source == null ? null : TileCompletionPolicy.operation(string(source.getStateDescription()), "pxt:");
        boolean waiting = TileCompletionPolicy.pending(pending);
        synchronized (tiles) {
            // A settled label may still carry this ticket: the owner process can be frozen
            // before its own 1.5 s restore runs, so keep finishing the hold here.
            if (id == null) { tiles.remove(instance); return; }
            Observation o = tiles.get(instance);
            if (o == null || !id.equals(o.id)) {
                if (!waiting && !TileCompletionPolicy.settled(pending)) { tiles.remove(instance); return; }
                o = new Observation(r, pending, id, System.currentTimeMillis());
                tiles.put(instance, o);
                scheduleWaitHint(instance, o);
            } else if (waiting && !pending.equals(o.pending)) o.pending = pending;
            if (r.stateDescription != null) r.stateDescription.set(output, "pxt:" + o.id);
            TileCompletionPolicy.Result result = o.result;
            if (result == null) {
                if (SystemClock.elapsedRealtime() - o.observedAt >= WAIT_HINT_MS) {
                    // No receipt is not proof of cancellation. Change the label only; keep
                    // the native glyph and allow this same ticket to settle later.
                    String hint = "切换待确认";
                    r.label.set(output, hint);
                    if (r.description != null) r.description.set(output, hint);
                    if (r.stateDescription != null) r.stateDescription.set(output, hint);
                }
                return;
            }
            int targetState = result.active ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE;
            if (o.icon == null) o.icon = r.completionIcon(instance, targetState, o);
            if (o.icon == null) return; // Never substitute an unscaled drawable on Vivo.
            String label = result.off && SystemClock.uptimeMillis() >= o.showUntil ? "个人热点" : result.label;
            if (!waiting && !label.contentEquals(pending) && TileCompletionPolicy.settled(pending)) {
                // The owner has published its own settled label (for example after the hotspot
                // was switched off in Settings). Stop overriding it with an older receipt.
                tiles.remove(instance);
                return;
            }
            r.icon.set(output, o.icon);
            if (r.supplier != null) {
                r.supplier.set(output, r.vivo ? o.iconSupplier(r.drawableIcon) : null);
            }
            r.state.setInt(output, targetState);
            r.label.set(output, label);
            if (r.subtitle != null) r.subtitle.set(output, "");
            if (r.description != null) r.description.set(output, label);
            if (r.stateDescription != null) r.stateDescription.set(output, "pxt:" + o.id);
        }
    }

    private void scheduleWaitHint(Object tile, Observation attempt) {
        java.lang.ref.WeakReference<Object> weak = new java.lang.ref.WeakReference<>(tile);
        main.postDelayed(() -> {
            Object view = weak.get();
            if (view == null) return;
            synchronized (tiles) {
                if (tiles.get(view) != attempt || attempt.result != null) return;
            }
            refresh(view, attempt.render);
        }, WAIT_HINT_MS);
    }

    private static void refresh(Object tile, Render r) {
        try { r.refresh.invoke(tile); }
        catch (ReflectiveOperationException | RuntimeException | LinkageError ignored) { }
    }
    private static String string(CharSequence s) { return s == null ? "" : s.toString(); }

    private static final class Observation {
        final Render render;
        long started;
        long observedAt = SystemClock.elapsedRealtime();
        String id;
        String pending;
        long showUntil;
        Object icon;
        Drawable.ConstantState iconState;
        Supplier<Object> supplier;
        TileCompletionPolicy.Result result;
        Supplier<Object> iconSupplier(Constructor<?> factory) {
            if (supplier == null) {
                Drawable.ConstantState source = iconState;
                Object fallback = icon;
                supplier = () -> {
                    if (source != null) {
                        try { return factory.newInstance(source.newDrawable()); }
                        catch (ReflectiveOperationException | RuntimeException ignored) { }
                    }
                    return fallback;
                };
            }
            return supplier;
        }
        Observation(Render render, String pending, String id, long started) {
            this.render = render; this.pending = pending; this.id = id; this.started = started;
        }
    }
    private static final class Entry {
        final Object tile;
        final Observation o;
        Entry(Object tile, Observation o) { this.tile = tile; this.o = o; }
    }
    private static final class Render {
        final Field component, user, tile, context, state, label, icon, supplier, subtitle, description, stateDescription;
        final Constructor<?> drawableIcon;
        final Method refresh;
        final boolean vivo;
        final Field userContext, contentSize;
        final Method showQsCenter, toSuperDrawable, toVivoDrawable;
        Render(Class<?> type, Class<?> view, boolean vivo) throws ReflectiveOperationException {
            this.vivo = vivo;
            if (vivo) {
                userContext = field(type, "mUserContext");
                contentSize = field(type, "mIconContentSize");
                Class<?> base = Class.forName("com.vivo.systemuiplugin.systemui.qs.tileimpl.VivoQSTileImpl",
                        false, type.getClassLoader());
                showQsCenter = method(base, "isShowQSCenter");
                toSuperDrawable = method(type, "toSuperDrawable", Context.class, Drawable.class, int.class, int.class);
                toVivoDrawable = method(type, "toVivoDrawable", Context.class, Drawable.class, int.class, int.class);
            } else {
                userContext = contentSize = null;
                showQsCenter = toSuperDrawable = toVivoDrawable = null;
            }
            component = field(type, "mComponent"); user = field(type, "mUser");
            tile = field(type, "mTile"); context = field(type, "mContext");
            state = field(view, "state"); label = field(view, "label"); icon = field(view, "icon");
            supplier = optional(view, "iconSupplier"); subtitle = optional(view, "secondaryLabel");
            description = optional(view, "contentDescription"); stateDescription = optional(view, "stateDescription");
            Class<?> iconType = Class.forName(vivo
                    ? "com.vivo.systemuiplugin.systemui.qs.tileimpl.VivoQSTileImpl$DrawableIcon"
                    : "com.android.systemui.qs.tileimpl.QSTileImpl$DrawableIcon", false, type.getClassLoader());
            drawableIcon = iconType.getConstructor(Drawable.class);
            if (!icon.getType().isAssignableFrom(iconType)) throw new NoSuchFieldException("compatible icon");
            refresh = type.getMethod("refreshState");
        }
        Object completionIcon(Object tileInstance, int targetState, Observation observation)
                throws ReflectiveOperationException {
            Context systemContext = (Context) context.get(tileInstance);
            Context iconContext = vivo ? (Context) userContext.get(tileInstance) : systemContext;
            if (systemContext == null || iconContext == null) return null;
            Drawable glyph = Icon.createWithResource(TARGET.getPackageName(), R.drawable.ic_tile_inactive)
                    .loadDrawable(iconContext);
            if (glyph == null) return null;
            if (vivo) {
                int size = contentSize.getInt(tileInstance);
                if (size <= 0) return null;
                // Match Vivo's padded canvas and its tint for the verified final state.
                Method convert = Boolean.TRUE.equals(showQsCenter.invoke(null)) ? toSuperDrawable : toVivoDrawable;
                Object normalized = convert.invoke(null, systemContext, glyph, targetState, size);
                if (!(normalized instanceof Drawable)) return null;
                glyph = (Drawable) normalized;
                observation.iconState = glyph.getConstantState();
            }
            return drawableIcon.newInstance(glyph);
        }
        private static Method method(Class<?> owner, String name, Class<?>... parameters)
                throws NoSuchMethodException {
            Method result = owner.getDeclaredMethod(name, parameters);
            if (!java.lang.reflect.Modifier.isStatic(result.getModifiers())) throw new NoSuchMethodException(name);
            result.setAccessible(true);
            return result;
        }
        private static Field optional(Class<?> c, String n) {
            try { return field(c,n); } catch (NoSuchFieldException missing) { return null; }
        }
        private static Field field(Class<?> c, String n) throws NoSuchFieldException {
            for (Class<?> at = c; at != null; at = at.getSuperclass()) {
                try { Field f = at.getDeclaredField(n); f.setAccessible(true); return f; }
                catch (NoSuchFieldException missing) { }
            }
            throw new NoSuchFieldException(n);
        }
    }
}
