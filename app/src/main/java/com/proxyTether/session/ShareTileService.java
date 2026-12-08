package com.proxyTether.session;

import android.database.ContentObserver;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.graphics.drawable.Icon;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;
import android.util.Log;
import android.widget.Toast;

import com.proxyTether.R;

import java.lang.ref.WeakReference;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** User clicks run in the sharing service. This binding only reads and presents state. */
public final class ShareTileService extends TileService {
    private static final String TAG = "ProxyTetherTile";
    private static final long REFRESH_MS = 2_500L;
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    // Remember the bound service even if an OEM stops listening while the tile is busy.
    private static WeakReference<ShareTileService> bound = new WeakReference<>(null);
    private static WeakReference<ShareTileService> visible = new WeakReference<>(null);

    static void transactionChanged() {
        MAIN.post(() -> {
            ShareTileService service = bound.get();
            if (service == null || service.destroyed) return;
            if (!service.showTransaction()) service.refresh();
        });
    }
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService probeWorker = Executors.newSingleThreadExecutor(
            task -> new Thread(task, "ProxyTether-tile-probe"));
    private final Runnable tick = this::refresh;
    private final ContentObserver observer = new ContentObserver(main) {
        @Override public void onChange(boolean self) { refresh(); }
    };
    // Main-thread fields. Coalesce observer and timer events, and never queue sleeping work.
    private boolean listening, destroyed, observing, probing, refreshAgain, goneRepair;
    private final TileFeedback.ReadOrder reads = new TileFeedback.ReadOrder();
    private static final TileFeedback.FailureNotice failure = new TileFeedback.FailureNotice();
    private TileFeedback previous;
    private static final TileFeedback.OffLabel offLabel = new TileFeedback.OffLabel();
    private final Runnable restoreOffLabel = () -> {
        if (bound.get() == this && previous == TileFeedback.OFF) paint(TileFeedback.OFF);
    };

    @Override public void onStartListening() {
        super.onStartListening();
        listening = true;
        visible = new WeakReference<>(this);
        bound = new WeakReference<>(this);
        reads.next();
        previous = null;
        // SystemUI keeps the previous custom-tile state while its asynchronous root read is in
        // flight. Clear that stale active label before probing so a settings-driven AP close
        // cannot flash "ordinary hotspot on" when the notification shade first opens.
        paint(TileFeedback.UNKNOWN);
        goneRepair = false;
        pausedSince = 0;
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
        main.removeCallbacks(restoreOffLabel);
        if (bound.get() == this) bound.clear();
        stopListening();
        probeWorker.shutdownNow();
        super.onDestroy();
    }

    private void stopListening() {
        listening = false;
        reads.next();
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
        bound = new WeakReference<>(this);
        if (SharingService.tilePhase() == SharingService.TILE_WORKING) {
            refresh();
            return;
        }
        long attempt = TileRequests.attempt();
        failure.clear(); // A new attempt must not inherit the previous attempt's error window.
        if (isLocked()) unlockAndRun(() -> dispatch(attempt));
        else dispatch(attempt);
    }

    private void dispatch(long attempt) {
        if (destroyed) return;
        TileRequests.click(this, attempt, () -> {
            reads.next();
            paint(TileFeedback.working(TileFeedback.SWITCHING));
        });
        refresh();
    }

    /** Transient states always outrank readbacks. Never turn blue on a tap or root broadcast alone. */
    private boolean showTransaction() {
        int phase = SharingService.tilePhase();
        if (phase == SharingService.TILE_WORKING) {
            if (publishedReceipt == null || publishedReceipt != SharingService.tileReceipt()) {
                paint(TileFeedback.working(SharingService.tileMessage()));
            }
            return true;
        }
        if (phase == SharingService.TILE_FAILED) {
            TileFeedback error = TileFeedback.failed(SharingService.tileMessage());
            long now = SystemClock.elapsedRealtime();
            if (failure.observe(TileRequests.attempt(), error.detail, now)) {
                Toast.makeText(this, error.detail, Toast.LENGTH_LONG).show();
            }
            if (failure.visible(now)) {
                paint(error);
                return true;
            }
        }
        if (phase == SharingService.TILE_IDLE) {
            TileFeedback verified = SharingService.tileResult();
            if (verified != null && previous != null && previous.kind == TileFeedback.Kind.WORKING) paint(verified);
        }
        return false;
    }

    private void refresh() {
        if (destroyed || (!listening && !hasPendingDisplay())) return;
        main.removeCallbacks(tick);
        if (listening) main.postDelayed(tick, REFRESH_MS);
        if (showTransaction()) {
            if (listening) readReceipt(() -> {});
            return;
        }
        if (probing) { refreshAgain = true; return; }
        probing = true;
        long order = reads.next(), attempt = TileRequests.attempt();
        probeWorker.execute(() -> {
            TileFeedback state = readState();
            main.post(() -> {
                probing = false;
                publishRead(order, attempt, state);
                if (refreshAgain) { refreshAgain = false; refresh(); }
            });
        });
    }

    private boolean hasPendingDisplay() {
        return previous != null && previous.kind == TileFeedback.Kind.WORKING;
    }

    private void publishRead(long order, long attempt, TileFeedback state) {
        if (destroyed || (!listening && !hasPendingDisplay())
                || !reads.current(order) || attempt != TileRequests.attempt()) return;
        // The hotspot may have been closed outside ProxyTether (settings switch or the system
        // itself). Ask the owner to retire its own record once per listening session so the
        // tile can settle; the retire script still refuses anything it cannot prove is ours.
        if (listening && !goneRepair && SharingService.tilePhase() == SharingService.TILE_IDLE) {
            boolean stale = state == TileFeedback.RESIDUE;
            if (state == TileFeedback.PAUSED) {
                if (pausedSince == 0) pausedSince = SystemClock.elapsedRealtime();
                // The VPN grace (5 s) has long expired in wall-clock terms, and no tunnel is
                // visible. Supervision cannot run while this process is frozen, so settle here.
                stale = !hasVpn() && SystemClock.elapsedRealtime() - pausedSince >= 5_000L;
            } else {
                pausedSince = 0;
            }
            if (stale) {
                goneRepair = true;
                TileRequests.click(this, TileRequests.attempt(), () -> {});
                return;
            }
        }
        if (!showTransaction()) paint(state);
    }

    private long pausedSince;

    private boolean hasVpn() {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm == null) return true; // Never conclude "gone" from a failed read.
        for (Network network : cm.getAllNetworks()) {
            NetworkCapabilities caps = cm.getNetworkCapabilities(network);
            if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return true;
        }
        return false;
    }

    private SharingService.TileReceipt publishedReceipt;
    private boolean readingReceipt;

    static void refreshOnRootCompletion(Runnable finished) {
        ShareTileService service = bound.get();
        if (service == null || service.destroyed || (!service.listening && !service.hasPendingDisplay())) {
            finished.run();
            return;
        }
        if (!service.readReceipt(finished)) {
            service.refresh();
            finished.run();
        }
    }

    private boolean readReceipt(Runnable finished) {
        SharingService.TileReceipt ticket = SharingService.tileReceipt();
        if (readingReceipt || ticket == null || ticket == publishedReceipt) return false;
        readingReceipt = true;
        long attempt = TileRequests.attempt();
        new Thread(() -> {
            TileFeedback result = verifiedReceipt(ticket);
            main.post(() -> {
                try {
                    readingReceipt = false;
                    if (!destroyed && (listening || hasPendingDisplay()) && result != null
                            && attempt == TileRequests.attempt() && SharingService.tileReceipt() == ticket) {
                        reads.next();
                        publishedReceipt = ticket;
                        paint(result);
                        Log.i(TAG, "Published independently verified root receipt");
                    }
                } finally { finished.run(); }
            });
        }, "ProxyTether-tile-receipt").start();
        return true;
    }

    private static TileFeedback verifiedReceipt(SharingService.TileReceipt ticket) {
        try {
            SafeRoot.Result receipt = SafeRoot.exec(RootScript.readCompletion(ticket.path, ticket.id), 2_000L);
            if (receipt.code != 0 || !receipt.out.startsWith("READY 0\n") || !RootScript.ok(receipt.out)) return null;
            TileFeedback state = readState();
            if (RootScript.ARM_RESULT.equals(ticket.path)) return state == TileFeedback.PROXY ? state : null;
            return state == TileFeedback.OFF || state == TileFeedback.ORDINARY ? state : null;
        } catch (RuntimeException error) {
            Log.w(TAG, "Could not verify detached receipt", error);
            return null;
        }
    }

    private static TileFeedback readState() {
        try {
            switch (SessionKernelStatus.read()) {
                case COMMITTED: return TileFeedback.PROXY;
                case PAUSED: return TileFeedback.PAUSED;
                case RESIDUE:
                case HOTSPOT_GONE:
                case FOREIGN_HOTSPOT: return TileFeedback.RESIDUE;
                case ABSENT:
                    SafeRoot.Result result = SafeRoot.exec("dumpsys -t 4 tethering", 5_000L);
                    if (result.code != 0) break;
                    switch (OrdinaryHotspot.mode(result.out)) {
                        case ORDINARY: return TileFeedback.ORDINARY;
                        case OFF: return TileFeedback.OFF;
                        default: break;
                    }
                    break;
                default: break;
            }
        } catch (RuntimeException error) {
            Log.w(TAG, "Read hotspot state failed", error);
        }
        // Keep a tap available for reporting a detailed refusal; only verified active turns blue.
        return TileFeedback.UNKNOWN;
    }

    private void paint(TileFeedback stateToShow) {
        if (destroyed) return;
        long now = SystemClock.uptimeMillis();
        TileFeedback view = offLabel.display(stateToShow, now);
        main.removeCallbacks(restoreOffLabel);
        if (view == TileFeedback.OFF) main.postDelayed(restoreOffLabel, offLabel.remaining(now));
        if (view.sameAs(previous)) return;
        try {
            Tile tile = getQsTile();
            if (tile == null) return;
            int state = Tile.STATE_INACTIVE;
            int icon = R.drawable.ic_tile_inactive;
            switch (view.kind) {
                case ON: state = Tile.STATE_ACTIVE; break; // On/off share the chain glyph; SystemUI colors the state.
                case WORKING: icon = R.drawable.ic_tile_working; break; // OriginOS may stop listening to unavailable tiles.
                case FAILURE: break; // No warning glyph: the label and toast carry the reason.
                default: break;
            }
            tile.setState(state);
            tile.setIcon(Icon.createWithResource(this, icon));
            tile.setLabel(view.label); // OriginOS can omit third-party tile subtitles entirely.
            tile.setSubtitle(view.detail);
            tile.setContentDescription(view.label + "，" + view.detail);
            if (Build.VERSION.SDK_INT >= 30) {
                // Only an in-flight label carries a ticket. Leaving the prior ticket on UNKNOWN
                // lets its old completion overlay a fresh read when the shade is reopened.
                String id = view.kind == TileFeedback.Kind.WORKING ? TileRequests.operationId() : null;
                tile.setStateDescription(id == null ? view.detail : "pxt:" + id);
            }
            tile.updateTile();
            previous = view;
            Log.i(TAG, "Published state=" + state + " " + view.label);
        } catch (RuntimeException error) {
            Log.w(TAG, "Could not update tile", error);
        }
    }
}
