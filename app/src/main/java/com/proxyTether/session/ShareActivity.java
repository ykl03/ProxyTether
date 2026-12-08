package com.proxyTether.session;

import com.proxyTether.R;

import android.app.Activity;
import android.database.ContentObserver;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.content.res.ColorStateList;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.widget.ImageView;
import android.widget.ScrollView;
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
    private int foreground, secondary, surface, accent, iconSurface, border;
    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private ContentObserver providerObserver;
    private int tickCount;
    private final Runnable ticker = this::onTick;

    private void onTick() {
        refreshVpn();
        // The provider probe is privileged, so ask it only every third visible tick.
        if (++tickCount % 3 == 0) refreshState();
        uiHandler.postDelayed(ticker, 2_000L);
    }
    private final Runnable delayedRefresh = this::refresh;

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        boolean night = (getResources().getConfiguration().uiMode & 0x30) == 0x20;
        foreground = color(night ? "#EAF0FC" : "#15253F");
        secondary = color(night ? "#B1C1D9" : "#4D607A");
        surface = color(night ? "#182439" : "#FFFFFF");
        accent = color(night ? "#B3CDFF" : "#1B53AF");
        iconSurface = color(night ? "#253A5B" : "#E9F1FF");
        border = color(night ? "#2B3C55" : "#DFE7F3");
        int page = color(night ? "#101827" : "#F3F6FC");
        getWindow().setStatusBarColor(android.graphics.Color.TRANSPARENT);
        getWindow().setNavigationBarColor(android.graphics.Color.TRANSPARENT);
        getWindow().getDecorView().setSystemUiVisibility(night ? 0
                : View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(page);
        LinearLayout root = vertical();
        if (Build.VERSION.SDK_INT >= 30) {
            getWindow().setDecorFitsSystemWindows(false);
            scroll.setOnApplyWindowInsetsListener((v, insets) -> {
                android.graphics.Insets b = insets.getInsets(WindowInsets.Type.systemBars()
                        | WindowInsets.Type.displayCutout());
                v.setPadding(b.left, b.top, b.right, b.bottom);
                return WindowInsets.CONSUMED;
            });
        }
        root.setPadding(dp(20), dp(20), dp(20), dp(24));
        scroll.addView(root, new ScrollView.LayoutParams(-1, -2));

        LinearLayout hero = vertical();
        hero.setPadding(dp(20), dp(18), dp(20), dp(20));
        GradientDrawable banner = new GradientDrawable(GradientDrawable.Orientation.TL_BR,
                new int[]{color("#153979"), color("#1F57B5")});
        banner.setCornerRadius(dp(24));
        hero.setBackground(banner);
        LinearLayout brand = new LinearLayout(this);
        brand.setGravity(Gravity.CENTER_VERTICAL);
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.mipmap.ic_launcher);
        logo.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        brand.addView(logo, new LinearLayout.LayoutParams(dp(42), dp(42)));
        TextView name = label("ProxyTether", 16, color("#FFFFFF"), true);
        LinearLayout.LayoutParams nameParams = new LinearLayout.LayoutParams(-2, -2);
        nameParams.setMarginStart(dp(10));
        brand.addView(name, nameParams);
        hero.addView(brand);
        TextView headline = label("共享代理网络", 26, color("#FFFFFF"), true);
        headline.setAccessibilityHeading(true);
        add(hero, headline, 10);
        add(hero, label("将手机的系统隧道共享给热点设备", 14, color("#DFEBFF"), false), 4);
        add(root, hero, 0);

        heading(root, "当前状态");
        LinearLayout status = card();
        state = statusRow(status, R.drawable.ic_dash_hotspot, "共享状态", "正在核对后台状态…");
        divider(status);
        vpn = statusRow(status, R.drawable.ic_dash_vpn, "代理网络", "正在检测系统隧道…");
        divider(status);
        rootText = statusRow(status, R.drawable.ic_dash_shield, "Root 授权", "正在检查授权…");
        for (TextView view : new TextView[]{state, rootText}) view.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        add(root, status, 8);

        heading(root, "快捷操作");
        LinearLayout actions = card();
        action(actions, R.drawable.ic_dash_refresh, "刷新状态", v -> { refresh(); checkRoot(); });
        divider(actions);
        grantButton = action(actions, R.drawable.ic_dash_shield, "申请 Root 授权", v -> requestRoot());
        divider(actions);
        TextView tileResult = label("", 13, secondary, false);
        Button addTile = action(actions, R.drawable.ic_dash_tile, "添加「个人热点」磁贴", null);
        addTile.setOnClickListener(v -> requestTile(addTile, tileResult));
        addResult(actions, tileResult);
        add(root, actions, 8);

        heading(root, "维护");
        LinearLayout maintenance = card();
        TextView cleanupResult = label("", 13, secondary, false);
        Button cleanup = action(maintenance, R.drawable.ic_dash_cleanup, "清理旧共享记录与规则", null);
        cleanup.setOnClickListener(v -> new android.app.AlertDialog.Builder(this)
                .setTitle("清理旧共享记录？")
                .setMessage("将核对并删除属于这份旧记录的转发规则、NAT 和路由，再归档记录。不会关闭普通热点或代理网络；活跃隔离热点、其他会话或未知资源会拒绝清理。")
                .setNegativeButton("取消", null)
                .setPositiveButton("清理", (dialog, which) -> cleanupRecord(cleanup, cleanupResult))
                .show());
        addResult(maintenance, cleanupResult);
        add(root, maintenance, 8);
        add(root, label("在「设置 → 个人热点」或控制中心切换。开启共享会重建热点，下游仅支持 IPv4。", 12, secondary, false), 14);
        setContentView(scroll);
    }

    private static int color(String hex) { return android.graphics.Color.parseColor(hex); }
    private int dp(float value) { return Math.round(value * getResources().getDisplayMetrics().density); }
    private LinearLayout vertical() {
        LinearLayout view = new LinearLayout(this);
        view.setOrientation(LinearLayout.VERTICAL);
        return view;
    }
    private TextView label(String text, int size, int tint, boolean strong) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(size);
        view.setTextColor(tint);
        if (strong) view.setTypeface(android.graphics.Typeface.DEFAULT, android.graphics.Typeface.BOLD);
        return view;
    }
    private GradientDrawable rounded(int fill, int radius) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(fill);
        bg.setCornerRadius(dp(radius));
        return bg;
    }
    private LinearLayout card() {
        LinearLayout card = vertical();
        GradientDrawable bg = rounded(surface, 18);
        bg.setStroke(dp(1), border);
        card.setBackground(bg);
        card.setClipToOutline(true);
        return card;
    }
    private void add(LinearLayout container, View child, int top) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(top);
        container.addView(child, params);
    }
    private void heading(LinearLayout root, String text) {
        TextView view = label(text, 14, secondary, true);
        view.setAccessibilityHeading(true);
        add(root, view, 16);
    }
    private void divider(LinearLayout card) {
        View line = new View(this);
        line.setBackgroundColor(border);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, dp(1));
        params.setMarginStart(dp(16));
        params.setMarginEnd(dp(16));
        card.addView(line, params);
    }
    private TextView statusRow(LinearLayout card, int icon, String title, String initial) {
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(14), dp(10), dp(14), dp(10));
        ImageView glyph = new ImageView(this);
        glyph.setImageResource(icon);
        glyph.setColorFilter(accent);
        glyph.setPadding(dp(8), dp(8), dp(8), dp(8));
        glyph.setBackground(rounded(iconSurface, 12));
        glyph.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        row.addView(glyph, new LinearLayout.LayoutParams(dp(36), dp(36)));
        LinearLayout text = vertical();
        LinearLayout.LayoutParams textParams = new LinearLayout.LayoutParams(0, -2, 1);
        textParams.setMarginStart(dp(12));
        row.addView(text, textParams);
        add(text, label(title, 14, foreground, true), 0);
        TextView value = label(initial, 13, secondary, false);
        add(text, value, 2);
        card.addView(row);
        return value;
    }
    private Button action(LinearLayout card, int icon, String text, View.OnClickListener listener) {
        Button button = new Button(this);
        button.setAllCaps(false);
        button.setTextSize(15);
        button.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
        button.setMinHeight(dp(50));
        button.setPaddingRelative(dp(16), dp(8), dp(16), dp(8));
        button.setBackground(new RippleDrawable(ColorStateList.valueOf(iconSurface), null, rounded(surface, 0)));
        button.setTextColor(new ColorStateList(new int[][]{new int[]{-android.R.attr.state_enabled}, new int[0]},
                new int[]{secondary, foreground}));
        android.graphics.drawable.Drawable drawable = getDrawable(icon).mutate();
        drawable.setTint(accent);
        drawable.setBounds(0, 0, dp(22), dp(22));
        button.setCompoundDrawablesRelative(drawable, null, null, null);
        button.setCompoundDrawablePadding(dp(12));
        button.setText(text);
        button.setOnClickListener(listener);
        card.addView(button, new LinearLayout.LayoutParams(-1, -2));
        return button;
    }
    private void addResult(LinearLayout card, TextView value) {
        value.setPadding(dp(16), 0, dp(16), dp(10));
        value.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        value.setVisibility(View.GONE);
        add(card, value, 0);
    }

    /**
     * Asks SystemUI to offer this app's tile. The request only works while an activity of the app
     * is in the foreground, which is why it lives on this screen rather than in the background.
     */
    private void requestTile(Button button, TextView status) {
        status.setVisibility(View.VISIBLE);
        if (Build.VERSION.SDK_INT < 33) {
            status.setText("当前系统版本不支持由应用主动添加磁贴，请在通知栏编辑页手动添加「个人热点」。");
            return;
        }
        button.setEnabled(false);
        status.setText("正在请求添加…");
        android.app.StatusBarManager bar = getSystemService(android.app.StatusBarManager.class);
        if (bar == null) {
            button.setEnabled(true);
            status.setText("系统状态栏服务不可用，请在通知栏编辑页手动添加「个人热点」。");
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
                return "已添加到通知栏快捷开关。点一下切换，长按打开系统个人热点设置。";
            case android.app.StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED:
                return "快捷开关已经添加，点一下切换，长按打开系统个人热点设置。";
            case android.app.StatusBarManager.TILE_ADD_REQUEST_ERROR_APP_NOT_IN_FOREGROUND:
                return "请在打开本页时再试一次。";
            case android.app.StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_NOT_ADDED:
            default:
                return "系统未添加该快捷开关，请在通知栏编辑页手动添加「个人热点」。";
        }
    }

    @Override protected void onResume() {
        super.onResume();
        refresh();
        checkRoot();
    }

    @Override protected void onStart() {
        super.onStart();
        // The provider answers from cache first and notifies when its worker probe finishes, so
        // observe instead of polling. A light visible ticker keeps the VPN card honest: VPN
        // transport callbacks can be missed, and enumerating networks costs no root.
        if (providerObserver == null) {
            providerObserver = new ContentObserver(uiHandler) {
                @Override public void onChange(boolean self) { refreshState(); }
            };
            getContentResolver().registerContentObserver(SessionControlProvider.URI, false, providerObserver);
        }
        uiHandler.removeCallbacks(delayedRefresh);
        uiHandler.removeCallbacks(ticker);
        tickCount = 0;
        uiHandler.postDelayed(delayedRefresh, 900L);
        uiHandler.postDelayed(delayedRefresh, 2600L);
        uiHandler.postDelayed(ticker, 2_000L);
    }

    @Override protected void onStop() {
        super.onStop();
        uiHandler.removeCallbacks(delayedRefresh);
        uiHandler.removeCallbacks(ticker);
        if (providerObserver != null) {
            getContentResolver().unregisterContentObserver(providerObserver);
            providerObserver = null;
        }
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
                    rootText.setText(ok ? "已授权" : known ? "未授权" : "授权状态待核实");
                }
                if (grantButton != null) {
                    grantButton.setEnabled(!ok);
                    grantButton.setText(ok ? "已授权 Root" : "申请 Root 授权");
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
        status.setVisibility(View.VISIBLE);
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
        refreshVpn();
        refreshState();
    }

    private void refreshVpn() {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm == null) {
            vpn.setText("无法读取代理网络状态");
        } else {
            int usable = 0;
            for (Network network : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) usable++;
            }
            if (usable == 1) vpn.setText("已检测到一个系统隧道");
            else if (usable == 0) vpn.setText("未检测到可用隧道，请先连接代理网络。");
            else vpn.setText("检测到 " + usable + " 个代理网络：请只保留一个连接。");
        }
    }

    private void refreshState() {
        try {
            Bundle s = getContentResolver().call(SessionControlProvider.URI, "snapshot", null, null);
            String message = s == null ? null : s.getString("message");
            state.setText(message == null ? "后台状态待核实" : message);
        } catch (RuntimeException error) {
            state.setText("无法读取后台状态");
        }
    }
}