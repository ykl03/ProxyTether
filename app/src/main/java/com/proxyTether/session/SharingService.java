package com.proxyTether.session;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.IBinder;
import android.os.SystemClock;
import android.util.Log;

import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Single owner of a sharing session.
 *
 * <p>The whole kernel transaction runs inside one root child ({@link RootScript}), not as a series
 * of Java steps. OriginOS freezes this process with {@code cgroup.freeze} — measured with
 * {@code persist.vivo.support.freeze_fgapp=true}, which freezes even a foreground service, and a
 * partial wake lock reported as DISABLED for a frozen uid. A step-by-step Java transaction is
 * suspended between steps and fails on deadlines that expired while it was merely not scheduled; a
 * single root child keeps running once started, so the arm completes regardless.
 *
 * <p>Consequently a frozen app does not stop the session: the rules live in the kernel and the
 * hotspot is owned by the platform's WifiService. What a freeze delays is only this app's own
 * supervision, so supervision is deliberately cheap and re-verifies from scratch on resume.
 */
public final class SharingService extends Service {
    private static final String TAG = "ProxyTetherSession";
    private static final int NOTICE = 1701;
    private static final String CHANNEL = "vpn-sharing";
    private static final int TABLE = 18399;
    private static final int LOOKUP = 17690;
    private static final int TERMINAL = 17691;

    static final String TILE_BIND = "com.proxyTether.action.TILE_BIND";
    private static final String ORDINARY_SCRIPT = RootScript.STATE_DIR + "/ordinary.sh";
    private static final String ORDINARY_RESULT = RootScript.STATE_DIR + "/ordinary.out";
    static final int TILE_IDLE = 0, TILE_WORKING = 1, TILE_FAILED = 2;
    private static volatile int tilePhase = TILE_IDLE;
    private static volatile String tileMessage = "";

    static int tilePhase() { return tilePhase; }
    static String tileMessage() { return tileMessage; }
    private static volatile TileFeedback tileResult;
    static TileFeedback tileResult() { return tileResult; }
    private static volatile TileReceipt tileReceipt;
    static TileReceipt tileReceipt() { return tileReceipt; }

    static final class TileReceipt {
        final String path, id;
        TileReceipt(String path, String id) { this.path = path; this.id = id; }
    }

    private ScheduledThreadPoolExecutor worker;
    private boolean active;
    private boolean changing;
    private boolean dirty;
    private RootScript.Plan ownedPlan;
    private final ProxyReconnect reconnect = new ProxyReconnect();
    private volatile boolean destroying;
    private boolean tileCommand;
    private String tileError;
    private TileFeedback tileSettled;
    private int startedId;
    private final TileBinder tileBinder = new TileBinder();

    @Override public void onCreate() {
        super.onCreate();
        worker = new ScheduledThreadPoolExecutor(1, r -> new Thread(r, "ProxyTether-owner"));
        worker.setRemoveOnCancelPolicy(true);
        worker.scheduleWithFixedDelay(this::monitor, 2, 2, TimeUnit.SECONDS);
    }

    private void showForegroundNotification() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CHANNEL, "代理热点共享", NotificationManager.IMPORTANCE_LOW));
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, ShareActivity.class),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification notice = new Notification.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_upload)
                .setContentTitle("代理热点共享")
                .setContentText("正在核对共享状态")
                .setContentIntent(open).setOngoing(true).build();
        if (Build.VERSION.SDK_INT >= 29) startForeground(NOTICE, notice, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE);
        else startForeground(NOTICE, notice);
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        // Only the existing Settings entry starts this service in the foreground.
        showForegroundNotification();
        startedId = startId;
        if (intent == null || !intent.hasExtra("enabled")) { stopSelf(startId); return START_NOT_STICKY; }
        final boolean requested = intent.getBooleanExtra("enabled", false);
        worker.execute(() -> transition(requested, startId));
        return START_NOT_STICKY; // Never restore a stale forwarding intent after process death.
    }

    /** Same-process binder; the manifest does not export the service. */
    final class TileBinder extends android.os.Binder {
        void submit() {
            int priorStart = startedId;
            long queued = SystemClock.elapsedRealtime();
            worker.execute(() -> {
                Log.i(TAG, "Tile request dequeued after " + (SystemClock.elapsedRealtime() - queued) + " ms");
                toggleFromTile(priorStart);
            });
        }
    }

    private static final class TileExpired extends IllegalStateException {
        TileExpired() { super("切换未提交，已超时，请重新点按"); }
    }

    private static void requireFreshClick(long submitBy) {
        if (submitBy <= 0 || SystemClock.elapsedRealtime() >= submitBy) throw new TileExpired();
    }

    private void toggleFromTile(int startId) {
        tileCommand = true;
        tileError = null;
        tileSettled = null;
        try {
            requireFreshClick(TileRequests.submitBy());
            if (destroying) throw new IllegalStateException("热点服务已关闭，请重试");
            // For our live plan, don't run the full dashboard/root status read before submitting
            // close. The locked retire script still checks the exact owner and AP identity and
            // preserves an ordinary hotspot. A vanished session is not a request to reopen it.
            if (active && ownedPlan != null) {
                transition(false, startId);
                return;
            }
            SessionKernelStatus.State state = SessionKernelStatus.read();
            requireFreshClick(TileRequests.submitBy());
            if (state.canRequestRetire()) {
                transition(false, startId);
            } else if (state == SessionKernelStatus.State.ABSENT) {
                SafeRoot.Result dump = SafeRoot.exec("dumpsys tethering", 4_000L);
                OrdinaryHotspot.Mode mode = dump.code == 0 ? OrdinaryHotspot.mode(dump.out) : OrdinaryHotspot.Mode.UNKNOWN;
                if (mode == OrdinaryHotspot.Mode.ORDINARY) {
                    publish("STARTING", "正在关闭普通热点…", false, true);
                    runOrdinary(OrdinaryHotspot.stop(), "普通热点未能关闭");
                    tileSettled = TileFeedback.OFF;
                    publish("OFF", "普通热点已关闭", false, false);
                } else if (mode == OrdinaryHotspot.Mode.OFF) {
                    if (hasVisibleVpn()) {
                        transition(true, startId);
                    } else {
                        String[] config = SessionControlProvider.hotspotCredentials();
                        if (config == null) throw new IllegalStateException("请先打开一次「个人热点」以读取已保存的配置");
                        if (!OrdinaryHotspot.valid(config[0], config[1])) throw new IllegalStateException("已保存的热点配置不可用");
                        publish("STARTING", "正在开启普通热点…", false, true);
                        runOrdinary(OrdinaryHotspot.start(config[0], config[1]), "普通热点未能开启");
                        tileSettled = TileFeedback.ORDINARY;
                        publish("OFF", "普通热点已开启（未共享代理网络）", false, false);
                    }
                } else {
                    throw new IllegalStateException("无法核实当前热点模式；未切换热点");
                }
            } else {
                throw new IllegalStateException(state == SessionKernelStatus.State.UNKNOWN
                        ? "尚未核实共享状态，请检查 root 授权"
                        : "旧共享状态异常，请在 ProxyTether 内强力清理后重试");
            }
        } catch (RuntimeException error) {
            String text = error.getMessage() == null ? "磁贴切换失败" : error.getMessage();
            Log.w(TAG, "Tile transition failed: " + text);
            publish("ERROR", text, false, false);
        } finally {
            tileCommand = false;
            tileResult = tileError == null ? tileSettled : null;
            updateTile(tileError == null ? TILE_IDLE : TILE_FAILED, tileError == null ? "" : tileError);
            if (!active) {
                TileRequests.release(tileBinder);
                if (startId != 0) stopSelf(startId);
            }
        }
    }

    private boolean hasVisibleVpn() {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm == null) throw new IllegalStateException("无法读取代理网络 状态；未开启普通热点");
        for (Network n : cm.getAllNetworks()) {
            NetworkCapabilities c = cm.getNetworkCapabilities(n);
            if (c == null) throw new IllegalStateException("当前网络正在切换，请稍后再试");
            if (c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return true;
        }
        return false;
    }

    private void runOrdinary(String script, String fallback) {
        // The temporary script can contain Base64 credentials. Remove its name as soon as the
        // child has opened it; the open file descriptor still carries the rest of the commands.
        String reply = stageAndRun(ORDINARY_SCRIPT, ORDINARY_RESULT,
                "rm -f " + ORDINARY_SCRIPT + " || exit 1\n" + script);
        if (!RootScript.ok(reply)) throw new IllegalStateException(reason(reply, fallback));
    }

    private void updateTile(int phase, String message) { updateTile(this, phase, message); }

    static void updateTile(android.content.Context context, int phase, String message) {
        if (phase != TILE_IDLE) tileResult = null;
        if (phase != TILE_WORKING || TileFeedback.SWITCHING.equals(message)) tileReceipt = null;
        tileMessage = message;
        tilePhase = phase;
        ShareTileService.transactionChanged();
        context.getContentResolver().notifyChange(SessionControlProvider.URI, null);
    }

    private void transition(boolean requested, int startId) {
        if (destroying || changing) return;
        if (tileCommand) requireFreshClick(TileRequests.submitBy());
        if (dirty && requested) {
            if (SessionKernelStatus.read() != SessionKernelStatus.State.ABSENT) {
                publish("ERROR", "旧会话尚未确认清理，请核对后再试", false, false);
                return;
            }
            dirty = false;
        }
        // The tile has already classified its click. Root independently validates owner, AP
        // instance and every resource under the operation lock, including after process recovery.
        if (!requested && !tileCommand) {
            SessionKernelStatus.State evidence = SessionKernelStatus.read();
            if (!evidence.canRequestRetire()) {
                publish("ERROR", "无法核实当前共享会话，未切换热点", false, false);
                return;
            }
        }
        if (!requested) reconnect.reset();
        if (requested && active) {
            if (reconnect.waiting()) publish("RECONNECTING", "等待代理网络恢复（最多 5 秒）", true, false);
            else publish("ACTIVE", "IPv4 代理共享已接管；下游 IPv6 已停用", true, false);
            return;
        }
        boolean wasActive = active, wasDirty = dirty;
        changing = true;
        publish("STARTING", requested ? "正在开启共享…" : "正在关闭并清理…", false, true);
        try {
            String reply;
            if (requested) {
                RootScript.Plan plan = plan();
                writeSecrets();
                reply = stageAndRun(RootScript.ARM_SCRIPT, RootScript.ARM_RESULT, RootScript.arm(plan));
                if (!RootScript.ok(reply)) throw new IllegalStateException(reason(reply, "未能开启共享"));
                ownedPlan = plan;
            } else {
                // Mark the attempt before launch: neither the catch path, the monitor, nor
                // onDestroy may issue a second retire just because the result was not observed.
                active = false;
                dirty = true;
                retireVerified(ownedPlan);
                dirty = false;
                ownedPlan = null;
            }
            active = requested;
            // Verified retire can preserve a foreground ordinary hotspot; probe after that case.
            if (tileCommand && requested) tileSettled = TileFeedback.PROXY;
            changing = false;
            publish(active ? "ACTIVE" : "OFF",
                    active ? "IPv4 代理共享已接管；下游 IPv6 已停用" : "代理共享已关闭", active, false);
            Log.i(TAG, requested ? "Session armed by single root transaction" : "Session retired");
            if (!active) {
                if (!tileCommand) TileRequests.release(tileBinder);
                if (startId != 0) stopSelf(startId);
            }
        } catch (RuntimeException error) {
            String reason = error.getMessage();
            Log.w(TAG, "Transition failed: " + reason);
            if (error instanceof TileExpired) { active = wasActive; dirty = wasDirty; }
            // A failure to observe a detached result does not prove the transaction failed.
            // In particular, do not start a competing retire for an enable/refusal or timeout.
            changing = false;
            publish("ERROR", reason == null ? "切换结果未确认" : reason, false, false);
        }
    }

    /**
     * Starts a staged script detached from this process and waits for its result file.
     *
     * <p>The wait is bounded but generous, and it tolerates this app being frozen meanwhile: the
     * script keeps running in its own session, so a pause here delays only the readback, not the
     * work. If the app is reclaimed before reading the result, the next status check re-reads the
     * same file instead of re-running anything.
     */
    private String stageAndRun(String scriptPath, String resultPath, String script) {
        String operationId = tileCommand ? TileRequests.operationId()
                : java.util.UUID.randomUUID().toString().replace("-", "");
        long deadline = tileCommand ? TileRequests.submitBy() : 0L;
        if (tileCommand) requireFreshClick(deadline);
        long start = SystemClock.elapsedRealtime();
        if (tileCommand) tileReceipt = new TileReceipt(resultPath, operationId);
        boolean systemUiBridge = RootScript.ARM_RESULT.equals(resultPath) || RootScript.RETIRE_RESULT.equals(resultPath);
        SafeRoot.Result launch = SafeRoot.exec(RootScript.submitTracked(scriptPath, resultPath, script,
                tileCommand, operationId, deadline, systemUiBridge));
        if ("BUSY".equals(launch.out.trim())) throw new IllegalStateException("上一笔切换仍在执行，请稍后再试");
        if (launch.code != 0 || !"LAUNCHED".equals(launch.out.trim())) {
            throw new IllegalStateException("无法确认事务已启动");
        }
        SafeRoot.Result done = null;
        try {
            done = SafeRoot.exec(RootScript.awaitCompletion(resultPath, operationId), 155_000L);
        } catch (RuntimeException delayedRead) {
            // The detached operation may have finished while OriginOS held this process frozen.
            if (Thread.currentThread().isInterrupted()) throw delayedRead;
            Log.i(TAG, "Waiter interrupted by timing; checking the same receipt");
        }
        if (done == null || done.code != 0) {
            // Read back exactly once; never submit another transaction here.
            done = SafeRoot.exec(RootScript.readCompletion(resultPath, operationId), 5_000L);
        }
        int newline = done.out.indexOf('\n');
        if (done.code == 0 && newline >= 0) {
            String receipt = done.out.substring(0, newline).trim();
            String output = done.out.substring(newline + 1);
            if ("READY 124".equals(receipt) && "VPTEXPIRED".equals(output.trim())) throw new TileExpired();
            Log.i(TAG, "Detached " + scriptPath.substring(scriptPath.lastIndexOf('/') + 1) + " " + receipt
                    + " after " + (SystemClock.elapsedRealtime() - start) + " ms, step=" + lastStep(output));
            if ("READY 0".equals(receipt) || (receipt.matches("READY [0-9]+")
                    && !RootScript.ok(output) && RootScript.failure(output) != null)) return output;
        }
        // The waiter timing out cannot tell us whether the independent root transaction stopped.
        String tail = SafeRoot.exec("tail -n 40 " + resultPath + " 2>/dev/null").out;
        throw new IllegalStateException("热点切换结果未确认：" + lastStep(tail));
    }

    /** The last STEP line a script printed, for a precise failure message. */
    private static String lastStep(String output) {
        if (output == null) return "无输出";
        String last = null;
        for (String line : output.split("\\r?\\n")) {
            String text = line.trim();
            if (!text.startsWith("STEP ")) continue;
            last = text.substring("STEP ".length());
        }
        return last == null ? "无输出" : last;
    }

    /**
     * Writes the hotspot credentials for the script to consume. They are base64-encoded by
     * {@link RootScript#secrets} so no quoting rule can be subverted, and the script deletes the
     * file once the hotspot is running.
     */
    private void writeSecrets() {
        // Credentials come from Settings, which alone can read the saved SoftAp configuration.
        // Reading an OEM file path here would bind this module to one vendor's layout.
        String[] credentials = SessionControlProvider.hotspotCredentials();
        if (credentials == null) {
            throw new IllegalStateException("请先在「个人热点」页面打开一次，以便读取热点名称和密码");
        }
        String body = RootScript.secrets(credentials[0], credentials[1]);
        // Keep the root-only copy current so the quick-settings tile can start a later session
        // even if this process is reclaimed before Settings reports again.
        SafeRoot.Result result = SafeRoot.exec(
                "mkdir -p " + RootScript.STATE_DIR + " && cat > " + RootScript.SECRET_FILE
                        + " <<'VPTSEC'\n" + body + "VPTSEC\nchmod 600 " + RootScript.SECRET_FILE + "\n"
                        + "cat > " + RootScript.CREDENTIAL_FILE + " <<'VPTCRE'\n" + body
                        + "VPTCRE\nchmod 600 " + RootScript.CREDENTIAL_FILE);
        if (result.code != 0) throw new IllegalStateException("无法写入热点凭据");
    }

    /** Captures the one user-visible VPN before the hotspot is disturbed. */
    private RootScript.Plan plan() {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        ProxyNetworkProfile profile = ProxyNetworkProfile.read(cm);
        String vpn = profile.iface;
        ProxyNetworkProfile.Physical physical = profile.scope.direct.isEmpty() ? null
                : ProxyNetworkProfile.readPhysical(cm, vpn);
        // A generous bound: this probe runs while the process may already be frozen, so a short
        // deadline expires without ever executing, and the failure would look like a real error.
        SafeRoot.Result indexQuery = SafeRoot.transaction(
                "ip -o link show dev " + vpn + " 2>/dev/null | sed -n 's/^\\([0-9][0-9]*\\): .*/\\1/p'");
        int vpnIndex;
        try {
            vpnIndex = Integer.parseInt(indexQuery.out.trim());
        } catch (NumberFormatException error) {
            throw new IllegalStateException("代理接口索引不可用");
        }
        if (indexQuery.code != 0) throw new IllegalStateException("无法核验代理网络 接口");
        String token = java.util.UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        return new RootScript.Plan(token, vpn, vpnIndex, profile.dns, TABLE, LOOKUP, TERMINAL,
                profile.scope, physical);
    }

    /** Turns a script failure into a short user-facing reason. */
    private static String reason(String reply, String fallback) {
        String detail = RootScript.failure(reply);
        return detail == null || detail.isEmpty() ? fallback : detail;
    }

    private void monitor() {
        if (!active || changing || destroying || reconnect.waiting()) return;
        // The kernel probe is the only authority here. It re-checks the committed route, ACL and
        // NAT digests, the AP mode, the IPv6 block and the physical uplink's netId. Asking the
        // ConnectivityManager as well would make a frozen or blind app-side view able to condemn a
        // perfectly healthy session; that is the failure mode the single-root-transaction design
        // exists to avoid.
        SessionKernelStatus.State evidence = SessionKernelStatus.read();
        if (evidence == SessionKernelStatus.State.COMMITTED) {
            publish("ACTIVE", "IPv4 代理共享已接管；下游 IPv6 已停用", true, false);
            return;
        }
        // The platform destroyed the hotspot (measured: Wi-Fi removed wlan2 with "No such
        // device"). No VPN grace can restore it, and leaving the tagged rules behind while the AP
        // is gone is exactly the orphan state that later blocks enabling. Tear down at once.
        if (evidence == SessionKernelStatus.State.HOTSPOT_GONE
                || evidence == SessionKernelStatus.State.FOREIGN_HOTSPOT) {
            reconnect.reset();
            failed(evidence == SessionKernelStatus.State.FOREIGN_HOTSPOT
                    ? "热点已被替换为普通热点；已撤销共享规则" : "热点已被系统关闭；已撤销共享规则");
            return;
        }
        reconnect.begin(SystemClock.elapsedRealtime());
        if (!ProxyReconnect.gate(ownedPlan, 0, reconnect.deadline())) {
            reconnect.reset();
            failed("无法确认流量已隔离；正在停止共享");
            return;
        }
        Log.i(TAG, "Downstream forwarding paused for VPN reconnection");
        publish("RECONNECTING", "等待代理网络恢复（最多 5 秒）", true, false);
        retryVpn();
    }

    /** The device's currently visible system VPN must still describe the same binding. */
    private Network returningVpn() {
        if (ownedPlan == null) return null;
        try {
            ConnectivityManager cm = getSystemService(ConnectivityManager.class);
            ProxyNetworkProfile current = ProxyNetworkProfile.read(cm);
            if (!ProxyReconnect.compatible(ownedPlan, current.iface, current.dns)
                    || !current.scope.equals(ownedPlan.scope)) return null;
            // The physical uplink is re-verified by the kernel probe (netId via ConnectivityService
            // plus the committed route/ACL digests). Deriving it again here would add root round
            // trips to every supervision tick, and supervision must stay cheap precisely because
            // this process can be frozen for minutes.
            return current.network;
        } catch (RuntimeException error) {
            Log.w(TAG, "VPN readback unavailable during supervision");
        }
        return null;
    }

    private void retryVpn() {
        if (!active || changing || destroying || !reconnect.waiting()) return;
        long now = SystemClock.elapsedRealtime();
        if (reconnect.expired(now)) {
            reconnect.reset();
            failed("代理网络在 5 秒内未恢复；已停止共享");
            return;
        }
        Network candidate = returningVpn();
        if (candidate != null) {
            try {
                // The interface name came from the validated original Plan, not user text.
                SafeRoot.Result link = SafeRoot.exec("ip -o link show dev " + ownedPlan.vpnIface, 1_000L);
                int colon = link.out.indexOf(':');
                int index = link.code == 0 && colon > 0 ? Integer.parseInt(link.out.substring(0, colon)) : 0;
                if (index > 0 && candidate.equals(returningVpn())
                        && !reconnect.expired(SystemClock.elapsedRealtime())
                        && ProxyReconnect.gate(ownedPlan, index, reconnect.deadline())) {
                    reconnect.reset();
                    Log.i(TAG, "Downstream forwarding resumed after VPN reconnection");
                    publish("ACTIVE", "IPv4 代理共享已恢复；下游 IPv6 已停用", true, false);
                    return;
                }
            } catch (RuntimeException ignored) { /* Stay closed, retry only within the original budget. */ }
        }
        long delay = Math.max(0, Math.min(400L, reconnect.deadline() - SystemClock.elapsedRealtime()));
        worker.schedule(this::retryVpn, delay, TimeUnit.MILLISECONDS);
    }

    /** VPTOK from this transaction means absence was read back, not just that deletes ran. */
    private void retireVerified(RootScript.Plan owner) {
        String script = owner == null ? RootScript.retire() : RootScript.retire(owner.token);
        String reply = stageAndRun(RootScript.RETIRE_SCRIPT, RootScript.RETIRE_RESULT, script);
        if (!RootScript.ok(reply)) throw new IllegalStateException(reason(reply, "未确认撤销，共享记录已保留"));
    }

    private void failed(String text) {
        active = false;
        changing = true;
        dirty = true;
        boolean retired = false;
        try {
            // Supervision can only retire the plan this worker armed. A replacement journal
            // belongs to another owner, even when it has the same interface and priorities.
            if (ownedPlan == null) throw new IllegalStateException("无法确认会话归属");
            retireVerified(ownedPlan);
            dirty = false;
            ownedPlan = null;
            retired = true;
        } catch (RuntimeException error) {
            text = "共享异常；未能确认安全撤销：" + error.getMessage();
        }
        changing = false;
        if (retired) {
            // The hotspot is gone at this point. Say so instead of leaving 「代理共享暂停」
            // on the tile, and tell SystemUI directly so a detached or frozen tile still settles.
            tileSettled = TileFeedback.OFF;
            publish("OFF", "热点已关闭（代理网络断开）", false, false);
            // Supervision owns no toggleFromTile finally block, so end the tile phase here;
            // otherwise showTransaction keeps repainting the working state forever.
            tileResult = TileFeedback.OFF;
            updateTile(TILE_IDLE, "");
            TileRequests.announceClosed();
        } else {
            publish("ERROR", text, false, false);
            updateTile(TILE_FAILED, text);
        }
        if (!tileCommand) TileRequests.release(tileBinder);
    }

    private void publish(String state, String message, boolean checked, boolean busy) {
        if (tileCommand && busy) updateTile(TILE_WORKING, message);
        if (tileCommand && "ERROR".equals(state)) tileError = message;
        SessionControlProvider.publish(this, state, message, checked, busy);
    }

    @Override public void onDestroy() {
        destroying = true;
        if (worker != null) {
            // A destroy without an explicit disable still has to leave the kernel clean.
            if (active) {
                worker.execute(() -> {
                    try {
                        if (active && ownedPlan != null) retireVerified(ownedPlan);
                    } catch (RuntimeException error) {
                        Log.w(TAG, "Owner shutdown retirement failed");
                    }
                });
            }
            worker.shutdown();
        }
        super.onDestroy();
    }

    @Override public IBinder onBind(Intent intent) {
        return intent != null && TILE_BIND.equals(intent.getAction()) ? tileBinder : null;
    }
}
