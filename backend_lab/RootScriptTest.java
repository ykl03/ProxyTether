package com.proxyTether.session;

/**
 * Structural checks for the generated transactions.
 *
 * <p>The scripts themselves are validated by {@code sh -n} on the device (see
 * {@code backend_lab/verify_scripts.sh}); this test pins the invariants that must hold regardless
 * of formatting: the gate is installed closed and opened last, every mutation carries the owner
 * tag, retirement deletes only tagged artifacts, and no caller text can reach the shell unquoted.
 */
public final class RootScriptTest {
    private static int checks;

    private static void ok(boolean result, String what) {
        if (!result) throw new AssertionError("check " + checks + ": " + what);
        ++checks;
    }

    private static int indexOf(String haystack, String needle, int from) {
        int at = haystack.indexOf(needle, from);
        if (at < 0) throw new AssertionError("missing: " + needle);
        return at;
    }

    public static void main(String[] args) {
        RootScript.Plan plan = new RootScript.Plan("abcdef123456", "tun0", 73, "172.19.0.2",
                18399, 17690, 17691);
        String arm = RootScript.arm(plan);
        String retire = RootScript.retire();

        // --- ordering: nothing may forward before the closed gate exists ---
        int gateCreate = indexOf(arm, "-N \"$GATE\"", 0);
        int gateHookIn = indexOf(arm, "-I FORWARD 1 -i \"$AP\"", 0);
        int ipv6Guard = indexOf(arm, "ipv6-guards", 0);
        int openGate = indexOf(arm, "open-gate", 0);
        int gateReplace = indexOf(arm, "-R \"$GATE\" 1", 0);
        ok(gateCreate < gateHookIn, "gate chain is created before it is hooked");
        ok(gateHookIn < ipv6Guard, "IPv4 gate is in place before IPv6 guards are added");
        ok(ipv6Guard < openGate, "IPv6 guards precede activation");
        ok(openGate <= gateReplace, "the gate is replaced only at the activation step");
        ok(gateReplace > indexOf(arm, "verify_armed", 0), "activation follows the readback");
        ok(arm.lastIndexOf("-R \"$GATE\" 1") == gateReplace, "the gate is replaced exactly once");

        // --- the downstream IPv6 kill switch must precede rule installation ---
        ok(indexOf(arm, "disable-downstream-ipv6", 0) < indexOf(arm, "closed-gate", 0),
                "IPv6 is disabled before any IPv4 rule is written");

        // --- the hotspot is (re)created by the transaction, not adopted ---
        ok(arm.contains("cmd wifi stop-lohs"), "existing hotspot is stopped first");
        ok(arm.contains("cmd wifi start-lohs"), "a fresh local-only hotspot is started");
        ok(indexOf(arm, "stop-lohs", 0) < indexOf(arm, "start-lohs", 0), "stop precedes start");

        // --- ownership tagging on every mutation ---
        for (String fragment : new String[]{
                "-j DROP", "-j \"$GATE\"", "-j \"$INCH\"", "-j MASQUERADE", "-j DNAT", "-j ACCEPT"}) {
            ok(arm.contains(fragment), "script installs " + fragment);
        }
        int tagnings = 0;
        for (int i = arm.indexOf("--comment \"$TAG\""); i >= 0; i = arm.indexOf("--comment \"$TAG\"", i + 1)) ++tagnings;
        ok(tagnings >= 14, "every installed rule carries the owner tag, got " + tagnings);

        // --- the tag must be derived from the token, never a constant ---
        ok(arm.contains("TAG=pxt4:abcdef123456"), "tag embeds the owner token");
        ok(retire.contains("$TAG"), "retirement scopes deletions by tag");
        ok(!retire.contains("flush"), "retirement never flushes");
        ok(!arm.contains("flush"), "arming never flushes");

        // --- retirement order: stop the AP before removing the path ---
        ok(indexOf(retire, "stop-hotspot", 0) < indexOf(retire, "remove-hooks", 0),
                "the hotspot is stopped before hooks are removed");
        ok(indexOf(retire, "verify-clean", 0) > indexOf(retire, "restore-ipv6", 0),
                "cleanliness is verified after restoration");
        ok(retire.contains("wait_ap_gone || die"), "retirement refuses to remove rules while an AP is live");

        // --- idempotent retirement, including recovery from a lost state file ---
        ok(retire.contains("NOTHING_TO_DO"), "a session with no state file is handled");
        // Refusing to clean a half-built session would strand it forever: the state file can be
        // gone while tagged rules remain (a failed arm deletes it on rollback). Recovery must
        // reconstruct what it needs from the live kernel and then remove everything.
        ok(retire.contains("recover-without-state"), "retirement recovers without a state file");
        ok(retire.contains("pxt4:[a-f0-9]{12}"), "the tag is recovered from live rules");
        ok(retire.contains("RECOVER tag="), "the recovered identity is reported");
        ok(!retire.contains("存在残留规则但缺少状态文件"),
                "tagged rules without a state file are no longer refused");
        ok(retire.contains("存在残留规则但无法确定归属标记"),
                "an unidentifiable residue is still refused rather than guessed at");

        // --- failure reporting is machine-readable ---
        ok(arm.contains("die()"), "a die helper exists");
        ok(arm.contains("VPTFAIL"), "failures are reported with a fixed marker");
        ok(arm.contains("echo VPTOK"), "success is reported with a fixed marker");

        // --- secrets never appear literally ---
        String secretBlob = RootScript.secrets("VT-Test-AP", "VTTestPass123");
        ok(secretBlob.contains("SSID_B64="), "SSID is base64 encoded");
        ok(!secretBlob.contains("VT-Test-AP"), "SSID does not appear literally");
        ok(!secretBlob.contains("VTTestPass123"), "passphrase does not appear literally");
        ok(secretBlob.contains("SEC=wpa2"), "secured hotspot is marked wpa2");
        ok(RootScript.secrets("x", "").contains("SEC=open"), "an empty passphrase means open");
        ok(arm.contains("base64 -d"), "the script decodes the credentials");

        // --- snapshot parsing ---
        String out = "STEP stop\nSNAPSHOT AP=wlan2 APIDX=120 APIP=10.1.2.3 SUBNET=10.1.2.0/24 VPN=tun0 DNS=172.19.0.2 TBL=18399\nVPTOK\n";
        ok(RootScript.snapshotFields(out).size() == 7, "seven snapshot fields");
        ok(RootScript.snapshotFields(out).contains("AP=wlan2"), "AP parsed");
        ok(RootScript.ok(out), "success detected");
        ok(RootScript.failure(out) == null, "no failure reported");

        String bad = "STEP verify\nVPTFAIL 读回校验失败\n";
        ok(!RootScript.ok(bad), "failure is not success");
        ok("读回校验失败".equals(RootScript.failure(bad)), "failure reason extracted");
        ok(RootScript.failure("nothing") == null, "absent failure marker yields null");
        ok(!RootScript.ok(null), "null output is not success");

        // --- completion detection must key on the marker, not on file existence ---
        String armPoll = RootScript.poll(RootScript.ARM_RESULT);
        ok(armPoll.contains("VPTOK"), "poll recognises a finished arm");
        ok(armPoll.contains("VPTFAIL"), "poll recognises a failed arm");
        ok(armPoll.contains("PENDING"), "poll reports an unfinished run");
        ok(armPoll.indexOf("PENDING") > 0, "an empty result file is pending, not ready");
        ok(!armPoll.contains("else echo READY"), "file existence alone is never ready");
        String retirePoll = RootScript.poll(RootScript.RETIRE_RESULT);
        ok(retirePoll.contains("VPTOK"), "poll works for retirement too");

        // --- refusal must happen BEFORE the rollback trap is armed ---
        // A stray "arm" request on an already-armed device must leave the live session alone.
        // Registering the EXIT trap first meant such a refusal rolled back the valid session.
        int refusal = indexOf(arm, "已有共享会话在运行", 0);
        int trapArm = indexOf(arm, "trap 'cleanup_partial' EXIT", 0);
        int firstMutation = indexOf(arm, "-N \"$GATE\"", 0);
        ok(refusal < trapArm, "the duplicate-session refusal precedes the rollback trap");
        ok(trapArm < firstMutation, "the rollback trap is armed before any mutation");
        ok(indexOf(arm, "策略优先级已被占用", 0) < trapArm, "the priority clash refusal also precedes the trap");
        ok(arm.indexOf("已有共享会话在运行", trapArm) < 0,
                "the duplicate-session check is not repeated after the trap");

        // --- the session file must be observable by the app's own uid ---
        ok(arm.contains("chmod 644 \"$STATEFILE\""), "the state file is world-readable");
        ok(arm.contains("chmod 755 \"$STATEDIR\""), "the state directory is traversable");
        ok(!arm.contains("chmod 666"), "the state file is never world-writable");

        // --- input validation: nothing unsafe may be embedded ---
        for (String badToken : new String[]{"", "abc", "ABCDEF123456", "abcdef12345g", "abcdef1234567"}) {
            try {
                new RootScript.Plan(badToken, "tun0", 73, "172.19.0.2", 18399, 17690, 17691);
                throw new AssertionError("bad token accepted: " + badToken);
            } catch (IllegalArgumentException expected) { ++checks; }
        }
        for (String badIface : new String[]{"", "tun0;id", "tun 0", "abcdefghijklmnop", "tun\n0", "$(id)"}) {
            try {
                new RootScript.Plan("abcdef123456", badIface, 73, "172.19.0.2", 18399, 17690, 17691);
                throw new AssertionError("bad iface accepted: " + badIface);
            } catch (IllegalArgumentException expected) { ++checks; }
        }
        for (String badIp : new String[]{"", "1.2.3", "1.2.3.4.5", "256.1.1.1", "01.2.3.4", "1.2.3.x"}) {
            try {
                new RootScript.Plan("abcdef123456", "tun0", 73, badIp, 18399, 17690, 17691);
                throw new AssertionError("bad ip accepted: " + badIp);
            } catch (IllegalArgumentException expected) { ++checks; }
        }
        for (int[] badNumbers : new int[][]{{0, 17690, 17691}, {70000, 17690, 17691},
                {18399, 0, 17691}, {18399, 99999, 17691}, {18399, 17690, 0}}) {
            try {
                new RootScript.Plan("abcdef123456", "tun0", 73, "172.19.0.2",
                        badNumbers[0], badNumbers[1], badNumbers[2]);
                throw new AssertionError("bad numeric accepted");
            } catch (IllegalArgumentException expected) { ++checks; }
        }
        ok(!RootScript.staging(RootScript.ARM_SCRIPT, "x").isEmpty(),
                "staging under the state dir is allowed");
        for (String outside : new String[]{"/data/local/tmp/ok.sh", "/data/data/com.proxyTether/x.sh",
                RootScript.STATE_DIR + "/../escape.sh"}) {
            try {
                RootScript.staging(outside, "x");
                throw new AssertionError("staging outside the state dir accepted: " + outside);
            } catch (IllegalArgumentException expected) { ++checks; }
        }

        System.out.println("PASS " + checks + " generated-transaction checks");
    }
}