package com.proxyTether.session;

import android.database.ContentObserver;
import android.os.Handler;
import android.os.Looper;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;
import android.util.Log;
import android.widget.Toast;

import java.lang.ref.WeakReference;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** User clicks run in the sharing service. This binding only reads and presents state. */
public final class ShareTileService extends TileService {
    private static final String TAG = "ProxyTetherTile";
    private static final long REFRESH_MS = 2_500L;
    private static WeakReference<ShareTileService> visible = new WeakReference<>(null);
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService probeWorker = Executors.newSingleThreadExecutor(
            task -> new Thread(task, "ProxyTether-tile-probe"));
    private final Runnable tick = this::refresh;
    private final ContentObserver observer = new ContentObserver(main) {
        @Override public void onChange(boolean self) { refresh(); }
    };
    // Main-thread fields. Coalesce observer and timer events, and never queue sleeping work.
    private boolean listening, destroyed, observing, probing, refreshAgain;
    private int previousState = -1;
    private String previousSubtitle;
    private String shownError;

    @Override public void onStartListening() {
        super.onStartListening();
        listening = true;
        visible = new WeakReference<>(this);
        previousState = -1;
        Log.i(TAG, "Listening started");
        if (!observing) {
            try {
                getContentResolver().registerContentObserver(SessionControlProvider.URI, false, observer);
                observing = true;
            } catch (RuntimeException error) {
                Log.w(TAG, "Could not observe hotspot state", error);
            }
        }
        refresh();
    }

    @Override public void onStopListening() {
        stopListening();
        super.onStopListening();
    }

    @Override public void onDestroy() {
        destroyed = true;
        stopListening();
        probeWorker.shutdownNow();
        super.onDestroy();
    }

    private void stopListening() {
        listening = false;
        if (visible.get() == this) visible.clear();
        refreshAgain = false;
        main.removeCallbacks(tick);
        if (observing) {
            getContentResolver().unregisterContentObserver(observer);
            observing = false;
        }
    }

    @Override public void onClick() {
        super.onClick();
        Log.i(TAG, "Click received");
        if (isLocked()) unlockAndRun(this::dispatch);
        else dispatch();
    }

    private void dispatch() {
        if (destroyed || SharingService.tilePhase() == SharingService.TILE_WORKING) return;
        shownError = null;
        TileRequests.click(this);
        refresh();
    }

    private void refresh() {
        if (!listening || destroyed) return;
        main.removeCallbacks(tick);
        main.postDelayed(tick, REFRESH_MS);
        int phase = SharingService.tilePhase();
        if (phase == SharingService.TILE_WORKING) {
            paint(previousState == Tile.STATE_ACTIVE ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE,
                    SharingService.tileMessage());
            return;
        }
        if (probing) { refreshAgain = true; return; }
        probing = true;
        probeWorker.execute(() -> {
            TileState state = readState();
            main.post(() -> {
                probing = false;
                if (!listening || destroyed) return;
                if (SharingService.tilePhase() != SharingService.TILE_WORKING) {
                    paint(state.state, state.subtitle);
                    if (SharingService.tilePhase() == SharingService.TILE_FAILED) {
                        String error = SharingService.tileMessage();
                        if (!error.equals(shownError)) {
                            shownError = error;
                            Toast.makeText(this, error, Toast.LENGTH_SHORT).show();
                        }
                    }
                }
                if (refreshAgain) { refreshAgain = false; refresh(); }
            });
        });
    }

    static void refreshOnRootCompletion(Runnable finished) {
        ShareTileService service = visible.get();
        if (service == null || !service.listening) { finished.run(); return; }
        // Broadcast delivery wakes a suspended receiver. Read once while it is live; don't
        // queue this behind the periodic probe or wait for the service's next poll.
        new Thread(() -> {
            TileState verified = readState();
            service.main.post(() -> {
                try {
                    if (service.listening && !service.destroyed) service.paint(verified.state, verified.subtitle);
                } finally { finished.run(); }
            });
        }, "ProxyTether-tile-completion").start();
    }

    private static TileState readState() {
        try {
            switch (SessionKernelStatus.read()) {
                case COMMITTED: return new TileState(Tile.STATE_ACTIVE, "代理共享已开启");
                case PAUSED: return new TileState(Tile.STATE_ACTIVE, "等待代理网络恢复");
                case ABSENT:
                    SafeRoot.Result result = SafeRoot.exec("dumpsys -t 4 tethering", 5_000L);
                    if (result.code != 0) break;
                    switch (OrdinaryHotspot.mode(result.out)) {
                        case ORDINARY: return new TileState(Tile.STATE_ACTIVE, "普通热点已开启");
                        case OFF: return new TileState(Tile.STATE_INACTIVE, "已关闭");
                        default: break;
                    }
                    break;
                default: break;
            }
        } catch (RuntimeException error) {
            Log.w(TAG, "Read hotspot state failed", error);
        }
        // Keep a tap available for reporting a detailed refusal; only verified active turns blue.
        return new TileState(Tile.STATE_INACTIVE, "状态待核实");
    }

    private void paint(int state, String subtitle) {
        if (destroyed || (state == previousState && subtitle.equals(previousSubtitle))) return;
        try {
            Tile tile = getQsTile();
            if (tile == null) return;
            tile.setState(state);
            tile.setSubtitle(subtitle);
            tile.setStateDescription(subtitle);
            tile.updateTile();
            previousState = state;
            previousSubtitle = subtitle;
            Log.i(TAG, "Published state=" + state + " " + subtitle);
        } catch (RuntimeException error) {
            Log.w(TAG, "Could not update tile", error);
        }
    }

    private static final class TileState {
        final int state;
        final String subtitle;
        TileState(int state, String subtitle) { this.state = state; this.subtitle = subtitle; }
    }
}
