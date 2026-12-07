package com.proxyTether.hook;

import android.content.Context;
import android.content.Intent;
import android.database.ContentObserver;
import android.net.Uri;
import android.net.wifi.SoftApConfiguration;
import android.net.wifi.WifiManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import java.lang.ref.WeakReference;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.UUID;

/** Scoped Settings-side adapter. Uses the OEM's own Wi-Fi controller, not system-service restarts. */
final class NativeSettingsBridge {
    private static final String TAG = "ProxyTetherBridge";
    private static final Uri URI = Uri.parse("content://com.proxyTether.session/state");
    private static final String CONTROLLER = "com.vivo.settings.tether.controller.VivoTetherSwitchPreferenceController";
    private final Context app;
    private final String instance = UUID.randomUUID().toString();
    private final Handler main = new Handler(Looper.getMainLooper());
    private WeakReference<Object> controller = new WeakReference<Object>(null);
    private WeakReference<Object> row = new WeakReference<Object>(null);
    private Method start, stop, checked, summary, enabled;
    private String token, handledCommand;
    private boolean registered;
    private long refreshUntil;
    private final Runnable recheck = this::refresh;
    private WifiManager.LocalOnlyHotspotReservation localReservation;
    private boolean localPending;
    private boolean cancelPendingLocal;

    NativeSettingsBridge(Context context) { app = context.getApplicationContext(); }

    void attach(Object nativePreference, Object sharePreference) throws ReflectiveOperationException {
        ClassLoader loader = nativePreference.getClass().getClassLoader();
        Class<?> controllerClass = Class.forName(CONTROLLER, false, loader);
        Object candidate = nativePreference.getClass().getMethod("getOnPreferenceChangeListener").invoke(nativePreference);
        if (!controllerClass.isInstance(candidate)) {
            throw new IllegalStateException("Native Wi-Fi preference controller not available");
        }
        controller = new WeakReference<Object>(candidate);
        row = new WeakReference<Object>(sharePreference);
        start = controllerClass.getMethod("startTether");
        stop = controllerClass.getMethod("stopTether");
        checked = sharePreference.getClass().getMethod("setChecked", boolean.class);
        summary = sharePreference.getClass().getMethod("setSummary", CharSequence.class);
        enabled = sharePreference.getClass().getMethod("setEnabled", boolean.class);
        Class<?> listener = Class.forName("androidx.preference.Preference$OnPreferenceChangeListener", false, loader);
        Object change = Proxy.newProxyInstance(listener.getClassLoader(), new Class<?>[]{listener}, (p, method, args) -> {
            switch (method.getName()) {
                case "onPreferenceChange":
                    boolean desired = args != null && args.length == 2 && Boolean.TRUE.equals(args[1]);
                    request(desired);
                    return false; // Only the backend's confirmed snapshot can check the row.
                case "hashCode": return System.identityHashCode(p);
                case "equals": return args != null && args.length == 1 && p == args[0];
                case "toString": return "ProxyTetherNativeChange";
                default: return null;
            }
        });
        sharePreference.getClass().getMethod("setOnPreferenceChangeListener", listener).invoke(sharePreference, change);
        try {
            Bundle registration = app.getContentResolver().call(URI, "register", instance, null);
            token = registration == null ? null : registration.getString("token");
            if (token == null) throw new IllegalStateException("Backend registration unavailable");
            if (!registered) {
                app.getContentResolver().registerContentObserver(URI, false, new ContentObserver(main) {
                    @Override public void onChange(boolean self) { refresh(); }
                });
                registered = true;
            }
            refreshUntil = Math.max(refreshUntil, android.os.SystemClock.elapsedRealtime() + 12_000);
            refresh();
            // Publish the saved hotspot credentials while this page is attached: the backend
            // cannot read them itself, and waiting until the user toggles the stock switch would
            // leave the sharing switch unusable on a fresh install.
            publishHotspotCredentials();
        } catch (RuntimeException ex) {
            checked.invoke(sharePreference, false);
            summary.invoke(sharePreference, "请先打开 ProxyTether 应用完成授权");
            Log.w(TAG, "Backend not attached: " + ex.getClass().getSimpleName());
        }
    }

    private void request(boolean desired) {
        try {
            Bundle answer = app.getContentResolver().call(URI, "request", desired ? "on" : "off", null);
            if (answer != null) {
                if (answer.getBoolean("accepted", false)) {
                    refreshUntil = android.os.SystemClock.elapsedRealtime() + 150_000;
                    refresh();
                } else {
                    android.widget.Toast.makeText(app, answer.getString("message", "共享请求未接受"),
                            android.widget.Toast.LENGTH_SHORT).show();
                    refresh();
                }
                return;
            }
        } catch (RuntimeException error) {
            Log.w(TAG, "Backend request unavailable: " + error.getClass().getSimpleName());
        }
        // Explicit visible entry, not a hidden service request. It performs no operation
        // until the user presses its button and grants the necessary permissions.
        Intent setup = new Intent().setClassName("com.proxyTether", "com.proxyTether.session.ShareActivity");
        setup.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        try { app.startActivity(setup); }
        catch (RuntimeException error) { Log.w(TAG, "Cannot open authorization screen"); }
    }

    /** Reads the saved SoftAp configuration and hands it to the backend. Best effort only. */
    private void publishHotspotCredentials() {
        try {
            WifiManager wifi = app.getSystemService(WifiManager.class);
            if (wifi == null) return;
            SoftApConfiguration config = (SoftApConfiguration)
                    WifiManager.class.getMethod("getSoftApConfiguration").invoke(wifi);
            if (config == null) return;
            reportCredentials(config);
        } catch (ReflectiveOperationException | RuntimeException error) {
            Log.w(TAG, "Hotspot credentials unavailable: " + error.getClass().getSimpleName());
        }
    }

    /**
     * Publishes the saved SSID/passphrase to the backend. Only Settings can read this
     * configuration, so the backend cannot obtain it on its own without hardcoding an OEM path.
     * Failure is logged, not thrown: the backend falls back to asking the user to reopen the page.
     */
    private void reportCredentials(SoftApConfiguration config) {
        try {
            Bundle report = new Bundle();
            report.putString("ssid", config.getSsid());
            report.putString("passphrase", config.getPassphrase());
            Bundle answer = app.getContentResolver().call(URI, "hotspot", null, report);
            if (answer == null || !answer.getBoolean("stored", false)) {
                Log.w(TAG, "Backend did not accept the hotspot credentials");
            }
        } catch (RuntimeException error) {
            Log.w(TAG, "Could not report hotspot credentials: " + error.getClass().getSimpleName());
        }
    }

    /** Retain the user's saved AP configuration without changing it on disk. */
    private void startOwnedLocalHotspot() throws ReflectiveOperationException {
        if (localReservation != null || localPending) throw new IllegalStateException("Local hotspot already requested");
        WifiManager wifi = app.getSystemService(WifiManager.class);
        if (wifi == null) throw new IllegalStateException("Wi-Fi manager unavailable");
        // Exact platform accessor, used here by Settings' existing privileged UID.
        // Unlike an ordinary app, Settings can supply its own full AP configuration.
        SoftApConfiguration config = (SoftApConfiguration)
                WifiManager.class.getMethod("getSoftApConfiguration").invoke(wifi);
        if (config == null || config.getSecurityType() == SoftApConfiguration.SECURITY_TYPE_OPEN) {
            throw new IllegalStateException("Saved hotspot security configuration unavailable");
        }
        reportCredentials(config);
        localPending = true;
        cancelPendingLocal = false;
        try {
            wifi.startLocalOnlyHotspotWithConfiguration(config, runnable -> main.post(runnable),
                    new WifiManager.LocalOnlyHotspotCallback() {
                        @Override public void onStarted(WifiManager.LocalOnlyHotspotReservation reservation) {
                            localPending = false;
                            if (cancelPendingLocal) {
                                reservation.close();
                                cancelPendingLocal = false;
                            } else {
                                localReservation = reservation;
                            }
                            Log.i(TAG, "Owned local-only hotspot started");
                        }
                        @Override public void onStopped() {
                            localPending = false;
                            localReservation = null;
                            cancelPendingLocal = false;
                            Log.i(TAG, "Owned local-only hotspot stopped");
                        }
                        @Override public void onFailed(int reason) {
                            localPending = false;
                            localReservation = null;
                            cancelPendingLocal = false;
                            Log.w(TAG, "Owned local-only hotspot failed: " + reason);
                        }
                    });
        } catch (RuntimeException error) {
            localPending = false;
            throw error;
        }
    }

    private void stopOwnedOrNative(Object nativeController) throws ReflectiveOperationException {
        if (localPending) {
            cancelPendingLocal = true;
            return; // The arriving reservation is closed before any normal AP can start.
        }
        if (localReservation != null) {
            WifiManager.LocalOnlyHotspotReservation reservation = localReservation;
            reservation.close();
            localReservation = null;
            return;
        }
        stop.invoke(nativeController);
    }

    private void refresh() {
        if (Looper.myLooper() != Looper.getMainLooper()) { main.post(this::refresh); return; }
        try {
            if (token != null) {
                Bundle command = null;
                try {
                    command = app.getContentResolver().call(URI, "pending", token, null);
                } catch (SecurityException staleController) {
                    // Provider restart invalidates its registration, not the read-only snapshot.
                    Bundle registration = app.getContentResolver().call(URI, "register", instance, null);
                    token = registration == null ? null : registration.getString("token");
                    if (token != null) publishHotspotCredentials();
                }
                String id = command == null ? null : command.getString("id");
                if (id != null && !id.equals(handledCommand)) {
                    handledCommand = id;
                    boolean accepted = false;
                    Object nativeController = controller.get();
                    if (nativeController != null) {
                        try {
                            if (!command.getBoolean("enable")) {
                                stopOwnedOrNative(nativeController);
                            } else if (command.getBoolean("localOnly")) {
                                startOwnedLocalHotspot();
                            } else {
                                if (localReservation != null || localPending) {
                                    throw new IllegalStateException("Local-only request not drained");
                                }
                                start.invoke(nativeController);
                            }
                            accepted = true;
                        } catch (ReflectiveOperationException | RuntimeException error) {
                            Log.w(TAG, "Native personal hotspot command rejected");
                        }
                    }
                    Bundle ack = new Bundle();
                    ack.putString("id", id);
                    ack.putBoolean("accepted", accepted);
                    app.getContentResolver().call(URI, "ack", token, ack);
                }
            }
            Bundle state = app.getContentResolver().call(URI, "snapshot", null, null);
            Object pref = row.get();
            if (pref != null && state != null) {
                checked.invoke(pref, state.getBoolean("active", false));
                enabled.invoke(pref, !state.getBoolean("busy", false));
                summary.invoke(pref, state.getString("message", "状态未确认"));
            }
        } catch (ReflectiveOperationException | RuntimeException error) {
            Object pref = row.get();
            if (pref != null) try {
                checked.invoke(pref, false);
                summary.invoke(pref, "后台状态未确认，不能判断共享已开启");
                enabled.invoke(pref, true);
            } catch (ReflectiveOperationException ignored) { Log.w(TAG, "Cannot update detached row"); }
            Log.w(TAG, "Session readback unavailable: " + error.getClass().getSimpleName());
        } finally {
            main.removeCallbacks(recheck);
            if (row.get() != null && android.os.SystemClock.elapsedRealtime() < refreshUntil) {
                main.postDelayed(recheck, 3_000);
            }
        }
    }
}
