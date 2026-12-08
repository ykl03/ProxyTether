package com.proxyTether.session;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Binder;
import android.os.Build;
import android.os.Bundle;
import android.os.Process;
import android.os.SystemClock;

import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * Small authenticated control boundary between Settings (platform UID) and our
 * own app. No root work occurs on Binder threads. It exposes no shell interface.
 * Android's shared system UID is a trust boundary, not individual-module identity.
 */
public final class SessionControlProvider extends ContentProvider {
    public static final Uri URI = Uri.parse("content://com.proxyTether.session/state");
    private static final Object LOCK = new Object();
    private static String state = "UNVERIFIED";
    private static String message = "后台尚未确认";
    private static boolean active;
    private static boolean busy;
    private static long lastUpdate;
    private static int controllerPid = -1;
    private static String controllerInstance;
    private static String controllerToken;
    private static String pendingId;
    private static boolean pendingEnable;
    private static boolean pendingLocalOnly;
    private static CountDownLatch pendingAck;
    private static boolean ackAccepted;
    /**
     * Hotspot credentials reported by Settings. Only Settings holds the privilege to read the
     * saved SoftAp configuration, so the backend cannot obtain them itself; keeping them here
     * avoids hardcoding any OEM configuration file path.
     */
    private static String hotspotSsid;
    private static String hotspotPass;

    @Override public boolean onCreate() { return true; }

    @Override public Bundle call(String method, String arg, Bundle extras) {
        int uid = Binder.getCallingUid();
        int pid = Binder.getCallingPid();
        boolean own = uid == Process.myUid();
        boolean settings = isSettingsUid(uid);
        if (!own && !settings) throw new SecurityException("Only Settings or ProxyTether may access session control");
        Bundle result = new Bundle();
        switch (method) {
            case "snapshot":
                if (!backendEnabled()) {
                    result.putString("state", "PREVIEW");
                    result.putString("message", "共享后端不可用：服务未启用");
                    result.putBoolean("active", false);
                    result.putBoolean("busy", false);
                    return result;
                }
                // The kernel-backed file is authoritative, not the cached flag. After the process
                // is frozen and reclaimed, the static state below is reset while the session may
                // still be forwarding. Worse, the "settled" test (!active && !busy) makes the cache
                // look permanently fresh once it holds OFF, so it would outrank a live session
                // forever. Disk wins whenever it disagrees.
                SessionKernelStatus.State evidence = kernelStatus();
                boolean hasRecord = evidence.canRequestRetire() && !evidence.armed();
                boolean paused = evidence == SessionKernelStatus.State.PAUSED;
                boolean armedOnDisk = paused || evidence == SessionKernelStatus.State.COMMITTED;
                synchronized (LOCK) {
                    boolean fresh = lastUpdate > 0 && ((!active && !busy)
                            || SystemClock.elapsedRealtime() - lastUpdate <= 12_000);
                    // An in-flight transition shows its own progress, with busy so the switch is
                    // disabled. This has to come first: while turning off, the state file still
                    // exists, and reporting ACTIVE there would hide the "撤销中" progress and
                    // re-enable the switch mid-flight.
                    if (fresh && busy) {
                        result.putString("state", state);
                        result.putString("message", message);
                        result.putBoolean("active", armedOnDisk);
                        result.putBoolean("busy", true);
                        result.putBoolean("controller", controllerToken != null);
                        return result;
                    }
                    if (armedOnDisk) {
                        // A cached OFF cannot contradict an armed session: the process may have been
                        // frozen and reclaimed, losing its memory while traffic still flows.
                        result.putString("state", paused ? "RECONNECTING" : "ACTIVE");
                        result.putString("message", paused ? "等待代理网络恢复；热点仍开启"
                                : "IPv4 代理共享已接管；下游 IPv6 已停用");
                        result.putBoolean("active", true);
                        result.putBoolean("busy", false);
                        result.putBoolean("controller", controllerToken != null);
                        return result;
                    }
                    boolean error = !busy && "ERROR".equals(state);
                    boolean unknown = evidence == SessionKernelStatus.State.UNKNOWN;
                    result.putString("state", error ? "ERROR" : hasRecord || unknown ? "UNVERIFIED" : "OFF");
                    result.putString("message", error ? message : hasRecord ? "共享有待清理；可点开关重试关闭"
                            : unknown || busy ? "后台状态暂未确认" : "共享已关闭");
                    // Checked here means there is a record to turn off, not that it can forward.
                    result.putBoolean("active", hasRecord);
                    // A "busy" that outlives the process that set it would leave the row stuck on
                    // "正在接管…" with the switch disabled. Once the heartbeat is stale, busy must
                    // be reported false so the user can act again.
                    result.putBoolean("busy", fresh && busy);
                    result.putBoolean("controller", controllerToken != null);
                }
                return result;
            case "hotspot":
                // Settings publishes the saved credentials; the backend never reads them itself.
                if (!settings || extras == null) throw new SecurityException("Invalid hotspot report");
                String ssid = extras.getString("ssid");
                String passphrase = extras.getString("passphrase");
                synchronized (LOCK) {
                    hotspotSsid = ssid;
                    hotspotPass = passphrase;
                }
                // Persist so the tile still works after this process is frozen and reclaimed.
                // Written by root with restrictive permissions; the app itself cannot read it.
                if (ssid != null && !ssid.isEmpty()) persistCredentials(ssid, passphrase == null ? "" : passphrase);
                result.putBoolean("stored", ssid != null && !ssid.isEmpty());
                return result;
            case "register":
                if (!settings || arg == null || !arg.matches("[a-f0-9-]{36}")) throw new SecurityException("Invalid Settings controller");
                synchronized (LOCK) {
                    if (pid != controllerPid || !arg.equals(controllerInstance)) {
                        if (pendingAck != null) {
                            ackAccepted = false;
                            pendingAck.countDown();
                        }
                        controllerPid = pid;
                        controllerInstance = arg;
                        controllerToken = UUID.randomUUID().toString();
                    }
                    result.putString("token", controllerToken);
                }
                return result;
            case "pending":
                synchronized (LOCK) {
                    if (!settings || pid != controllerPid || !same(arg, controllerToken)) throw new SecurityException("Stale Settings controller");
                    result.putString("id", pendingId);
                    result.putBoolean("enable", pendingEnable);
                    result.putBoolean("localOnly", pendingLocalOnly);
                }
                return result;
            case "ack":
                synchronized (LOCK) {
                    if (!settings || pid != controllerPid || !same(arg, controllerToken)) throw new SecurityException("Invalid acknowledgment");
                    if (extras != null && same(extras.getString("id"), pendingId) && pendingAck != null) {
                        ackAccepted = extras.getBoolean("accepted", false);
                        pendingAck.countDown();
                    }
                }
                return result;
            case "request":
                if (!"on".equals(arg) && !"off".equals(arg)) throw new IllegalArgumentException("Expected on/off");
                if (!backendEnabled()) {
                    result.putBoolean("accepted", false);
                    result.putString("message", "共享后端未启用：请重新安装本应用");
                    return result;
                }
                // Idempotent by design: asking for the state that already holds must not tear a
                // working session down. The row can read stale after a freeze, so the kernel-side
                // file decides what "already holds" means, never the caller's belief.
                SessionKernelStatus.State observed = kernelStatus();
                boolean alreadyArmed = observed == SessionKernelStatus.State.COMMITTED
                        || observed == SessionKernelStatus.State.PAUSED;
                if (observed == SessionKernelStatus.State.UNKNOWN) {
                    result.putBoolean("accepted", false);
                    result.putString("message", "尚未核实共享状态，请检查 ProxyTether 的 root 授权后再试");
                    return result;
                }
                if ("on".equals(arg) && observed.canRequestRetire() && !alreadyArmed) {
                    result.putBoolean("accepted", false);
                    result.putString("message", "旧共享记录未核实，暂不切换热点");
                    return result;
                }
                if ("on".equals(arg) && alreadyArmed) {
                    result.putBoolean("accepted", true);
                    result.putString("message", "共享已在运行");
                    return result;
                }
                if ("off".equals(arg) && !observed.canRequestRetire()) {
                    result.putBoolean("accepted", true);
                    result.putString("message", "共享未在运行");
                    return result;
                }
                synchronized (LOCK) {
                    if (busy) {
                        result.putString("message", "正在切换热点，请稍候");
                        result.putBoolean("accepted", false);
                        return result;
                    }
                }
                // Cheap pre-flight only; the authoritative check runs on the worker. Refusing
                // here turns an obvious mistake into an immediate, specific message instead of
                // tearing down a healthy hotspot only to fail during the transaction.
                if ("on".equals(arg)) {
                    String missing = missingPrerequisite();
                    if (missing != null) {
                        result.putBoolean("accepted", false);
                        result.putString("message", missing);
                        return result;
                    }
                }
                Intent service = new Intent(getContext(), SharingService.class);
                service.putExtra("enabled", "on".equals(arg));
                long identity = Binder.clearCallingIdentity();
                try {
                    if (Build.VERSION.SDK_INT >= 26) getContext().startForegroundService(service);
                    else getContext().startService(service);
                    result.putBoolean("accepted", true);
                } catch (RuntimeException error) {
                    result.putBoolean("accepted", false);
                    result.putString("message", "无法启动后台会话，请检查通知权限");
                } finally {
                    Binder.restoreCallingIdentity(identity);
                }
                return result;
            default:
                throw new IllegalArgumentException("Unknown session operation");
        }
    }

    /**
     * Read-only prerequisite probe for an enable request. Returns null when nothing obvious
     * is missing, otherwise a user-facing reason. Runs no root command and mutates nothing:
     * the real, authoritative checks happen on the service worker.
     */
    private String missingPrerequisite() {
        Context context = getContext();
        if (context == null) return "应用上下文不可用";
        try {
            android.net.ConnectivityManager cm =
                    (android.net.ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return "网络服务不可用";
            int vpns = 0;
            for (android.net.Network network : cm.getAllNetworks()) {
                android.net.NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                if (caps != null && caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) {
                    // Only a VPN that is actually usable as an upstream counts.
                    if (caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)) vpns++;
                }
            }
            if (vpns == 0) return "未检测到代理网络：请先连接代理网络 再开启共享";
            if (vpns > 1) return "检测到多个代理网络：请只保留一个连接后重试";
        } catch (RuntimeException error) {
            return "无法读取网络状态，暂不允许开启";
        }
        return null;
    }

    /** Stores the reported credentials under root-only permissions for later tile use. */
    private void persistCredentials(final String ssid, final String passphrase) {
        new Thread(() -> {
            try {
                SafeRoot.Result result = SafeRoot.exec(RootScript.persistSecrets(ssid, passphrase));
                if (result.code != 0) android.util.Log.w("ProxyTetherCredentials",
                        "Could not persist credentials: " + RootScript.failure(result.out));
            } catch (RuntimeException error) {
                android.util.Log.w("ProxyTetherCredentials", "Could not persist credentials", error);
            }
        }, "ProxyTether-credentials").start();
    }

    /** Credentials reported by Settings, or null when none were supplied yet. */
    static String[] hotspotCredentials() {
        synchronized (LOCK) {
            if (hotspotSsid != null && !hotspotSsid.isEmpty()) {
                return new String[]{hotspotSsid, hotspotPass == null ? "" : hotspotPass};
            }
        }
        // The process may have been reclaimed since Settings last reported them; fall back to the
        // root-written cache rather than failing every later request.
        return loadPersistedCredentials();
    }

    private static String[] loadPersistedCredentials() {
        try {
            SafeRoot.Result result = SafeRoot.exec(RootScript.readSecrets(), 4_000L);
            if (result.code != 0) return null;
            String ssid = null;
            String pass = null;
            for (String line : result.out.split("\\r?\\n")) {
                String text = line.trim();
                if (text.startsWith("SSID_B64=")) {
                    ssid = new String(java.util.Base64.getDecoder().decode(
                            text.substring("SSID_B64=".length())), java.nio.charset.StandardCharsets.UTF_8);
                } else if (text.startsWith("PASS_B64=")) {
                    pass = new String(java.util.Base64.getDecoder().decode(
                            text.substring("PASS_B64=".length())), java.nio.charset.StandardCharsets.UTF_8);
                }
            }
            if (ssid == null || ssid.isEmpty()) return null;
            return new String[]{ssid, pass == null ? "" : pass};
        } catch (RuntimeException error) {
            android.util.Log.w("ProxyTetherCredentials", "Cached credentials unavailable", error);
            return null;
        }
    }

    static void clearHotspotCredentials() {
        synchronized (LOCK) {
            hotspotSsid = null;
            hotspotPass = null;
        }
        // The root-only cache is intentionally kept: retiring one session must not make the
        // quick-settings tile unable to start the next one.
    }

    private static final java.util.concurrent.ExecutorService probeWorker =
            java.util.concurrent.Executors.newSingleThreadExecutor(r -> new Thread(r, "ProxyTether-ui-probe"));
    private static SessionKernelStatus.State probeState = SessionKernelStatus.State.UNKNOWN;
    private static long probeAt;
    private static boolean probing;
    private static long probeGeneration;

    static void recordCleanupFinished(Context context) {
        synchronized (LOCK) {
            ++probeGeneration;
            probeAt = 0;
            probeState = SessionKernelStatus.State.UNKNOWN;
            if (!busy) { state = "OFF"; message = "共享已关闭"; active = false; }
        }
        context.getContentResolver().notifyChange(URI, null);
    }

    /** Binder returns promptly; the privileged read is single-flight on a worker. */
    private SessionKernelStatus.State kernelStatus() {
        Context context = getContext();
        synchronized (LOCK) {
            long age = SystemClock.elapsedRealtime() - probeAt;
            if (!probing && (probeAt == 0 || age >= 2_000)) {
                probing = true;
                long generation = probeGeneration;
                probeWorker.execute(() -> {
                    SessionKernelStatus.State next = SessionKernelStatus.read();
                    boolean changed;
                    synchronized (LOCK) {
                        probing = false;
                        // An expired cached result was exposed as UNKNOWN. Refresh the row even
                        // when the newly verified state equals the old cache (e.g. ABSENT).
                        changed = generation != probeGeneration || probeState != next
                                || probeAt == 0 || SystemClock.elapsedRealtime() - probeAt > 12_000;
                        android.util.Log.i("ProxyTetherReadback", "Readback=" + next);
                        if (generation == probeGeneration) {
                            probeState = next;
                            probeAt = SystemClock.elapsedRealtime();
                        }
                    }
                    if (changed && context != null) context.getContentResolver().notifyChange(URI, null);
                });
            }
            return age <= 12_000 ? probeState : SessionKernelStatus.State.UNKNOWN;
        }
    }

    private boolean backendEnabled() {        Context context = getContext();
        if (context == null) return false;
        try {
            android.content.pm.ServiceInfo service = context.getPackageManager().getServiceInfo(
                    new android.content.ComponentName(context, SharingService.class), 0);
            return service.enabled && service.applicationInfo.enabled;
        } catch (android.content.pm.PackageManager.NameNotFoundException error) {
            return false;
        }
    }

    private boolean isSettingsUid(int uid) {
        try {
            int settingsUid = getContext().getPackageManager().getPackageUid("com.android.settings", 0);
            return uid == settingsUid && uid % 100_000 == 1000;
        } catch (android.content.pm.PackageManager.NameNotFoundException ignored) {
            return false;
        }
    }

    static void publish(Context context, String nextState, String text, boolean checked, boolean changing) {
        synchronized (LOCK) {
            state = nextState;
            message = text;
            active = checked;
            busy = changing;
            lastUpdate = SystemClock.elapsedRealtime();
        }
        context.getContentResolver().notifyChange(URI, null);
    }

    /** Runs on our worker. Acceptance is only a method-call ack, never AP-state proof. */
    static void commandHotspot(Context context, boolean enable, boolean localOnly) throws InterruptedException {
        CountDownLatch latch;
        String id;
        synchronized (LOCK) {
            if (controllerToken == null || pendingAck != null) throw new IllegalStateException("No free native hotspot controller");
            id = UUID.randomUUID().toString();
            pendingId = id;
            pendingEnable = enable;
            pendingLocalOnly = localOnly;
            ackAccepted = false;
            pendingAck = latch = new CountDownLatch(1);
        }
        try {
            context.getContentResolver().notifyChange(URI, null);
            if (!latch.await(4, TimeUnit.SECONDS)) throw new IllegalStateException("Settings did not accept the hotspot command");
            synchronized (LOCK) {
                if (!id.equals(pendingId) || !ackAccepted) throw new IllegalStateException("Native hotspot command rejected");
            }
        } finally {
            synchronized (LOCK) {
                if (id.equals(pendingId)) {
                    pendingAck = null;
                    pendingId = null;
                }
            }
        }
    }

    private static boolean same(String a, String b) { return a != null && a.equals(b); }
    @Override public Cursor query(Uri uri, String[] p, String s, String[] a, String sort) { throw new UnsupportedOperationException(); }
    @Override public String getType(Uri uri) { return "vnd.android.cursor.item/vnd.com.proxyTether.session"; }
    @Override public Uri insert(Uri uri, ContentValues values) { throw new UnsupportedOperationException(); }
    @Override public int delete(Uri uri, String s, String[] a) { throw new UnsupportedOperationException(); }
    @Override public int update(Uri uri, ContentValues values, String s, String[] a) { throw new UnsupportedOperationException(); }
}
