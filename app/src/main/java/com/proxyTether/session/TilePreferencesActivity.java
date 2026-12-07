package com.proxyTether.session;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.os.Bundle;

/**
 * Long-press target for the quick-settings tile: opens the system's own personal-hotspot page.
 *
 * <p>It is a separate, invisible hop rather than reusing {@link ShareActivity}, because the
 * platform's {@code QS_TILE_PREFERENCES} action always opens the declared activity, and the useful
 * destination here is the OEM page that owns the hotspot switch and its saved configuration.
 *
 * <p>The Settings activity name is the one this device actually publishes; a plain
 * {@code TetherSettingsActivity} is not the vivo entry point. Falling back to the app's own screen
 * keeps the long press useful if a future build renames it.
 */
public final class TilePreferencesActivity extends Activity {
    /** Verified on PD2520: the vivo hotspot page, not AOSP TetherSettings. */
    private static final String HOTSPOT_SETTINGS =
            "com.android.settings/.Settings$VivoTetherSettingsActivity";

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        if (openHotspotSettings()) {
            finish();
            return;
        }
        // Fall back to this app's own status screen rather than doing nothing.
        startActivity(new Intent(this, ShareActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP));
        finish();
    }

    private boolean openHotspotSettings() {
        ComponentName component = ComponentName.unflattenFromString(HOTSPOT_SETTINGS);
        if (component == null) return false;
        Intent intent = new Intent().setComponent(component)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        try {
            startActivity(intent);
            return true;
        } catch (RuntimeException missing) {
            android.util.Log.w("ProxyTetherTile", "Hotspot settings unavailable", missing);
            return false;
        }
    }
}