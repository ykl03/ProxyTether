package com.proxyTether.hook;

import android.content.Context;
import android.os.Bundle;
import android.util.Log;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;

import io.github.libxposed.api.XposedModule;
import io.github.libxposed.api.XposedModuleInterface;

/** Settings-only UI/control bridge. No routing or root commands execute in Settings. */
public final class ProxyTetherModule extends XposedModule {
    private static final String TAG = "ProxyTether";
    private static final String SETTINGS = "com.android.settings";
    private static final String HOTSPOT_FRAGMENT = "com.vivo.settings.tether.VivoTetherSettings";
    private static final String STOCK_SWITCH = "enable_wifi_ap";
    private static final String SHARE_KEY = "com.proxyTether.share_proxy_preview";
    private boolean settingsProcess, systemUiProcess;
    private SystemUiTileBridge tileBridge;
    private boolean installed;
    private String lastSkip;

    @Override public void onModuleLoaded(XposedModuleInterface.ModuleLoadedParam param) {
        settingsProcess = !param.isSystemServer() && SETTINGS.equals(param.getProcessName());
        systemUiProcess = !param.isSystemServer() && "com.android.systemui".equals(param.getProcessName());
    }

    @Override public synchronized void onPackageReady(XposedModuleInterface.PackageReadyParam param) {
        if (systemUiProcess && "com.android.systemui".equals(param.getPackageName()) && tileBridge == null) {
            tileBridge = new SystemUiTileBridge(this);
            tileBridge.install(param.getClassLoader());
            return;
        }
        if (installed || !settingsProcess || !SETTINGS.equals(param.getPackageName())) return;
        // No firmware check: any device whose Settings uses the same vivo hotspot fragment can try.
        // Failing to find the fragment or preference classes is reported below, so an unsupported
        // build simply shows no extra row instead of being excluded up front.
        try {
            ClassLoader loader = param.getClassLoader();
            Class<?> page = Class.forName(HOTSPOT_FRAGMENT, false, loader);
            Ui ui = new Ui(page, Class.forName("androidx.preference.Preference", false, loader),
                    Class.forName("androidx.preference.PreferenceScreen", false, loader),
                    Class.forName("androidx.preference.VivoCheckBoxPreference", false, loader));
            register(page.getDeclaredMethod("onCreate", Bundle.class), ui);
            installed = true;
            register(page.getDeclaredMethod("onResume"), ui);
            log(Log.INFO, TAG, "Native hotspot UI bridge registered");
        } catch (Exception | LinkageError error) {
            log(Log.WARN, TAG, "Hotspot UI registration failed", error);
        }
    }

    private void register(Method method, Ui ui) {
        hook(method).intercept(chain -> {
            Object fragment = chain.getThisObject();
            Object result = chain.proceed();
            if (ui.page.isInstance(fragment)) {
                try {
                    String reason = ui.attach(fragment);
                    if (reason == null) lastSkip = null;
                    else if (!reason.equals(lastSkip)) {
                        lastSkip = reason;
                        log(Log.INFO, TAG, "Hotspot row not ready: " + reason);
                    }
                } catch (Exception | LinkageError error) {
                    log(Log.WARN, TAG, "Hotspot row not attached", error);
                }
            }
            return result;
        });
    }

    private static final class Ui {
        final Class<?> page;
        final Constructor<?> rowConstructor;
        final Method getScreen, restricted, find, add, context, parent, order;
        final Method key, title, summary, persistent, enabled, selectable, setOrder;
        NativeSettingsBridge bridge;

        Ui(Class<?> page, Class<?> pref, Class<?> screen, Class<?> row) throws ReflectiveOperationException {
            this.page = page;
            rowConstructor = row.getConstructor(Context.class);
            getScreen = page.getMethod("getPreferenceScreen");
            restricted = page.getMethod("isUiRestricted");
            find = screen.getMethod("findPreference", CharSequence.class);
            add = screen.getMethod("addPreference", pref);
            context = pref.getMethod("getContext");
            parent = pref.getMethod("getParent");
            order = pref.getMethod("getOrder");
            key = pref.getMethod("setKey", String.class);
            title = pref.getMethod("setTitle", CharSequence.class);
            summary = pref.getMethod("setSummary", CharSequence.class);
            persistent = pref.getMethod("setPersistent", boolean.class);
            enabled = pref.getMethod("setEnabled", boolean.class);
            selectable = pref.getMethod("setSelectable", boolean.class);
            setOrder = pref.getMethod("setOrder", int.class);
        }

        String attach(Object fragment) throws ReflectiveOperationException {
            if (Boolean.TRUE.equals(restricted.invoke(fragment))) return "restricted page";
            Object screen = getScreen.invoke(fragment);
            if (screen == null) return "screen not ready";
            Object stock = find.invoke(screen, STOCK_SWITCH);
            if (stock == null) return "stock switch not ready";
            Context ctx = (Context) context.invoke(stock);
            Object row = find.invoke(screen, SHARE_KEY);
            boolean fresh = row == null;
            if (fresh) row = rowConstructor.newInstance(ctx);
            key.invoke(row, SHARE_KEY);
            title.invoke(row, "共享代理网络");
            summary.invoke(row, "共享时仅提供 IPv4，切换会重开个人热点");
            persistent.invoke(row, false);
            selectable.invoke(row, true);
            enabled.invoke(row, true);
            if (bridge == null) bridge = new NativeSettingsBridge(ctx);
            bridge.attach(stock, row);
            if (fresh) {
                Object group = parent.invoke(stock);
                if (group == null || !add.getDeclaringClass().isInstance(group)) group = screen;
                int stockOrder = (Integer) order.invoke(stock);
                if (stockOrder < Integer.MAX_VALUE) setOrder.invoke(row, stockOrder + 1);
                if (!Boolean.TRUE.equals(add.invoke(group, row))) return "row rejected";
            }
            return null;
        }
    }
}
