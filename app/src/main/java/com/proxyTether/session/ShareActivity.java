package com.proxyTether.session;

import com.proxyTether.R;

import android.app.Activity;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.Bundle;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * Local status/authorization entry. Reads the session state from {@link SessionControlProvider}
 * and shows whether a user-visible VPN exists. Starts or stops nothing by itself: enabling and
 * disabling go through the Settings row, which is the only place that owns the hotspot.
 */
public final class ShareActivity extends Activity {
    private TextView vpn;
    private TextView state;
    private TextView rootText;
    private Button grantButton;
    private volatile Boolean rootGranted;
    private boolean checkingRoot;

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        int pad = Math.round(24 * getResources().getDisplayMetrics().density);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);
        if (Build.VERSION.SDK_INT >= 30) root.setOnApplyWindowInsetsListener((v, insets) -> {
            android.graphics.Insets b = insets.getInsets(WindowInsets.Type.systemBars());
            v.setPadding(pad + b.left, pad + b.top, pad + b.right, pad + b.bottom);
            return insets;
        });
        TextView title = new TextView(this);
        title.setText("共享代理网络");
        title.setTextSize(22);
        root.addView(title);
        TextView status = new TextView(this);
        status.setPadding(0, pad, 0, pad);
        status.setText("开关位于「设置 → 个人热点」。开启会重启个人热点，下游只获得 IPv4。"
                + "本页只显示状态，不能代替开关。");
        root.addView(status);
        vpn = new TextView(this);
        vpn.setPadding(0, 0, 0, pad);
        root.addView(vpn);
        state = new TextView(this);
        state.setPadding(0, 0, 0, pad);
        root.addView(state);
        Button check = new Button(this);
        check.setText("刷新状态");
        check.setOnClickListener(v -> refresh());
        root.addView(check);
        // Root managers grant per-app superuser only when the app itself asks. Doing it here
        // makes the authorization reachable without adb, and is the one step the user must
        // approve on-device. Safe to press repeatedly: `id -u` changes nothing.
        Button grant = new Button(this);
        grant.setText("申请 root 授权");
        grant.setOnClickListener(v -> requestRoot());
        root.addView(grant);
        grantButton = grant;
        rootText = new TextView(this);
        rootText.setPadding(0, 0, 0, pad);
        root.addView(rootText);
        Button cleanup = new Button(this);
        cleanup.setText("强力清理旧共享记录与规则");
        TextView cleanupResult = new TextView(this);
        cleanup.setOnClickListener(v -> new android.app.AlertDialog.Builder(this)
                .setTitle("清理旧共享记录？")
                .setMessage("将核对并删除属于这份旧记录的转发规则、NAT 和路由，再归档记录。不会关闭普通热点或代理网络；活跃隔离热点、其他会话或未知资源会拒绝清理。")
                .setNegativeButton("取消", null)
                .setPositiveButton("清理", (dialog, which) -> cleanupRecord(cleanup, cleanupResult))
                .show());
        root.addView(cleanup);
        root.addView(cleanupResult);
        // Exposes the tile through the platform's own add flow; no system setting is written
        // directly, and the user still confirms in the SystemUI sheet.
        Button addTile = new Button(this);
        addTile.setText("添加到通知栏快捷开关");
        TextView tileResult = new TextView(this);
        addTile.setOnClickListener(v -> requestTile(addTile, tileResult));
        root.addView(addTile);
        root.addView(tileResult);
        setContentView(root);
    }

    /**
     * Asks SystemUI to offer this app's tile. The request only works while an activity of the app
     * is in the foreground, which is why it lives on this screen rather than in the background.
     */
    private void requestTile(Button button, TextView status) {
        if (Build.VERSION.SDK_INT < 33) {
            status.setText("当前系统版本不支持由应用主动添加磁贴，请在通知栏编辑页手动添加「热点共享」。");
            return;
        }
        button.setEnabled(false);
        status.setText("正在请求添加…");
        android.app.StatusBarManager bar = getSystemService(android.app.StatusBarManager.class);
        if (bar == null) {
            button.setEnabled(true);
            status.setText("系统状态栏服务不可用，请在通知栏编辑页手动添加「热点共享」。");
            return;
        }
        bar.requestAddTileService(
                new android.content.ComponentName(this, ShareTileService.class),
                getString(R.string.tile_label),
                android.graphics.drawable.Icon.createWithResource(this, R.drawable.ic_tile_inactive),
                getMainExecutor(),
                result -> {
                    button.setEnabled(true);
                    status.setText(tileResultText(result));
                });
    }

    private static String tileResultText(int result) {
        switch (result) {
            case android.app.StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED:
                return "已添加到通知栏快捷开关。点一下切换，长按打开本页。";
            case android.app.StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED:
                return "快捷开关已经添加，点一下切换，长按打开本页。";
            case android.app.StatusBarManager.TILE_ADD_REQUEST_ERROR_APP_NOT_IN_FOREGROUND:
                return "请在打开本页时再试一次。";
            case android.app.StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_NOT_ADDED:
            default:
                return "系统未添加该快捷开关，请在通知栏编辑页手动添加「热点共享」。";
        }
    }

    @Override protected void onResume() {
        super.onResume();
        refresh();
        checkRoot();
    }

    /**
     * Reports whether superuser is already available, and greys out the request button when it is.
     * The probe is read-only ({@code id -u}), runs off the main thread, and is re-run on resume so
     * a grant made in the root manager shows up without restarting the app.
     */
    private void checkRoot() {
        if (checkingRoot) return;
        checkingRoot = true;
        new Thread(() -> {
            Boolean granted;
            try {
                SafeRoot.Result result = SafeRoot.exec("id -u");
                granted = result.code == 0 && "0".equals(result.out.trim());
            } catch (RuntimeException error) {
                // A missing root manager or a denied prompt is "not granted", never an error page.
                granted = Boolean.FALSE;
            }
            final boolean ok = Boolean.TRUE.equals(granted);
            final boolean known = granted != null;
            rootGranted = granted;
            runOnUiThread(() -> {
                checkingRoot = false;
                if (isFinishing() || isDestroyed()) return;
                if (rootText != null) {
                    rootText.setText(ok ? "root 授权：已获得" : known ? "root 授权：未获得" : "root 授权：无法确认");
                }
                if (grantButton != null) {
                    grantButton.setEnabled(!ok);
                    grantButton.setAlpha(ok ? 0.4f : 1f);
                    grantButton.setText(ok ? "已授权 root" : "申请 root 授权");
                }
            });
        }, "ProxyTether-root-status").start();
    }

    /**
     * Triggers the root manager's grant prompt from this app's own process. Must run off the
     * main thread because {@link SafeRoot} forbids main-thread execution; the prompt itself is
     * shown by the root manager. Nothing is granted silently: the user approves on-device.
     */
    private void requestRoot() {
        state.setText("正在向 root 管理器申请授权，请在弹窗中允许…");
        new Thread(() -> {
            String text;
            try {
                SafeRoot.Result result = SafeRoot.exec("id -u");
                boolean root = result.code == 0 && "0".equals(result.out.trim());
                text = root ? "已获得 root 授权，可以开启共享。"
                        : "未获得 root 授权：请确认已在 root 管理器中允许 ProxyTether。";
            } catch (RuntimeException error) {
                String reason = error.getMessage();
                text = reason == null ? "申请 root 授权失败" : reason;
            }
            final String done = text;
            runOnUiThread(() -> {
                state.setText(done);
                refresh();
            });
        }, "ProxyTether-root-request").start();
    }

    private void cleanupRecord(Button button, TextView status) {
        button.setEnabled(false);
        status.setText("正在核对旧共享记录…");
        new Thread(() -> {
            String outcome;
            try {
                SafeRoot.Result result = SafeRoot.exec(StaleSessionCleanup.script());
                String reply = result.out.trim();
                if (result.code == 0 && (reply.equals("ARCHIVED") || reply.equals("NOTHING"))) {
                    SessionControlProvider.recordCleanupFinished(getApplicationContext());
                    outcome = reply.equals("ARCHIVED") ? "旧共享记录已归档，可以重新尝试开启。" : "没有需要清理的旧记录。";
                } else {
                    String reason = RootScript.failure(reply);
                    outcome = reason == null ? "未能确认安全清理，未报告成功。" : reason;
                }
            } catch (RuntimeException error) {
                outcome = "无法完成核对，请检查 ProxyTether 的 root 授权。";
            }
            final String text = outcome;
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed()) return;
                button.setEnabled(true);
                refresh();
                status.setText(text);
            });
        }, "ProxyTether-manual-cleanup").start();
    }

    private void refresh() {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm == null) {
            vpn.setText("无法读取代理网络 状态");
        } else {
            int usable = 0;
            for (Network network : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) usable++;
            }
            if (usable == 1) vpn.setText("检测到一个可用代理网络，可以开启共享。");
            else if (usable == 0) vpn.setText("未检测到可用代理网络：请先连接代理网络 再开启共享。");
            else vpn.setText("检测到 " + usable + " 个代理网络：请只保留一个连接。");
        }
        try {
            Bundle s = getContentResolver().call(SessionControlProvider.URI, "snapshot", null, null);
            String message = s == null ? null : s.getString("message");
            state.setText("共享状态：" + (message == null ? "后台未确认" : message));
        } catch (RuntimeException error) {
            state.setText("共享状态：无法读取后台状态");
        }
    }
}