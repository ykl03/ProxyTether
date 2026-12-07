package com.proxyTether.session;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import java.util.concurrent.atomic.AtomicBoolean;

/** Private completion notification, used only for a readback of the real hotspot state. */
public final class TileCompletionReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        if (intent == null || !"com.proxyTether.action.TILE_TRANSACTION_FINISHED".equals(intent.getAction())) return;
        Log.i("ProxyTetherTile", "Detached root transaction finished");
        PendingResult pending = goAsync();
        AtomicBoolean done = new AtomicBoolean();
        Handler main = new Handler(Looper.getMainLooper());
        Runnable finish = () -> { if (done.compareAndSet(false, true)) pending.finish(); };
        main.postDelayed(finish, 7_000L);
        ShareTileService.refreshOnRootCompletion(() -> {
            main.removeCallbacks(finish);
            finish.run();
        });
    }
}
