package com.proxyTether.session;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Log;

/** Keeps the existing transaction owner reachable after SystemUI detaches the tile view. */
final class TileRequests {
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static Connection current;
    private static final TileFeedback.Attempts attempts = new TileFeedback.Attempts();
    static long attempt() { return attempts.current(); }
    private static volatile String operationId;
    static String operationId() { return operationId; }

    /** A supervision-driven stop has no transaction receipt of its own; announce it anyway. */
    static void announceClosed() {
        String id = operationId;
        if (id == null || !id.matches("[a-f0-9]{32}")) return;
        String command = RootScript.silentResult(id, "热点已关闭");
        if (command.isEmpty()) return;
        try { SafeRoot.exec(command, 3_000L); }
        catch (RuntimeException error) { Log.w("ProxyTetherTile", "Could not announce supervision stop", error); }
    }
    private static volatile long submitBy;
    static long submitBy() { return submitBy; }

    private TileRequests() { }

    /** Main-thread entry. The user is clicking a bound QS tile, not launching a background FGS. */
    static void click(Context context, long observedAttempt, Runnable accepted) {
        if (!attempts.accept(observedAttempt, SharingService.tilePhase() == SharingService.TILE_WORKING)) return;
        submitBy = SystemClock.elapsedRealtime() + 8_000L;
        operationId = java.util.UUID.randomUUID().toString().replace("-", "");
        accepted.run(); // Publish to SystemUI before binder I/O, even on an immediate bind failure.
        Context app = context.getApplicationContext();
        SharingService.updateTile(app, SharingService.TILE_WORKING, TileFeedback.SWITCHING);
        if (current != null && current.binder != null) {
            current.submit();
            return;
        }
        Connection next = new Connection(app);
        current = next;
        try {
            Intent service = new Intent(app, SharingService.class).setAction(SharingService.TILE_BIND);
            next.registered = app.bindService(service, next, Context.BIND_AUTO_CREATE);
            if (!next.registered) next.fail("无法连接热点事务服务，请稍后重试");
            else MAIN.postDelayed(next.timeout, 8_000L);
        } catch (RuntimeException denied) {
            Log.w("ProxyTetherTile", "Could not bind hotspot transaction owner", denied);
            next.fail("系统未能连接热点事务服务，请稍后重试");
        }
    }

    static void release(SharingService.TileBinder binder) {
        MAIN.post(() -> {
            Connection c = current;
            if (c != null && c.binder == binder && SharingService.tilePhase() != SharingService.TILE_WORKING) c.close();
        });
    }

    private static final class Connection implements ServiceConnection {
        final Context app;
        final Runnable timeout = () -> fail("等待热点事务服务超时，请稍后重试");
        SharingService.TileBinder binder;
        boolean registered;

        Connection(Context app) { this.app = app; }

        @Override public void onServiceConnected(ComponentName name, IBinder service) {
            if (current != this || binder != null) return;
            MAIN.removeCallbacks(timeout);
            if (!(service instanceof SharingService.TileBinder)) {
                fail("热点事务服务返回了未知接口");
                return;
            }
            binder = (SharingService.TileBinder) service;
            submit();
        }

        void submit() {
            try { binder.submit(); }
            catch (RuntimeException error) { fail("未能提交热点事务，请稍后重试"); }
        }

        @Override public void onServiceDisconnected(ComponentName name) { fail("热点事务服务断开，切换结果待核实"); }
        @Override public void onBindingDied(ComponentName name) { fail("热点事务服务已更新，请重试"); }
        @Override public void onNullBinding(ComponentName name) { fail("热点事务服务未提供绑定接口"); }

        void fail(String text) {
            if (current != this) return;
            // Releasing the binding after a settled close also disconnects it. Only a failure
            // while the transaction is still running may replace the verified tile with an error.
            boolean running = SharingService.tilePhase() == SharingService.TILE_WORKING;
            close();
            if (running) SharingService.updateTile(app, SharingService.TILE_FAILED, text);
        }

        void close() {
            if (current != this) return;
            current = null;
            MAIN.removeCallbacks(timeout);
            binder = null;
            if (registered) {
                try { app.unbindService(this); }
                catch (RuntimeException error) { Log.w("ProxyTetherTile", "Could not release binding", error); }
            }
        }
    }
}
