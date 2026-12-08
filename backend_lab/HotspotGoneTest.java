package com.proxyTether.session;

/** Locks the hotspot-gone path: it must tear down at once, not wait out the VPN grace. */
public final class HotspotGoneTest {
    private static int checks;
    private static void ok(boolean c, String what) { if (!c) throw new AssertionError(checks + ": " + what); ++checks; }

    public static void main(String[] args) {
        ok(java.util.Arrays.asList(SessionKernelStatus.State.values())
                .contains(SessionKernelStatus.State.HOTSPOT_GONE), "the probe can report a lost hotspot");
        ok(java.util.Arrays.asList(SessionKernelStatus.State.values())
                .contains(SessionKernelStatus.State.FOREIGN_HOTSPOT), "the probe can report a replaced hotspot");
        String retire = RootScript.retire();
        ok(retire.contains("ap already gone"), "retirement tolerates an already-destroyed hotspot");
        ok(retire.contains("LocalHotspotState"), "retirement still recognises our own hotspot");
        ok(retire.contains("VPTNOTE ordinary hotspot is live; keeping it"),
                "an ordinary hotspot is kept, not stopped");
        ok(retire.contains("while [ \"$mode\" = local ]"), "do not wait for an ordinary hotspot to vanish");
        ok(retire.contains("if [ -n \"$stopped_index\" ] && [ \"$mode\" = off ]")
                && retire.contains("= \"$stopped_index\""), "restore IPv6 only on the original surviving AP");
        ok(retire.contains("热点接口已替换，未关闭") && retire.contains("safe_file \"$A\""), "compare legacy and current ifindex before stop");
        ok(retire.contains("存在其他热点"), "an unrelated hotspot is never stopped or stripped");
        System.out.println("PASS " + checks + " hotspot-gone handling checks");
    }
}