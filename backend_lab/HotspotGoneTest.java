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
        ok(retire.contains("OURS=2") && retire.contains("if [ \"$OURS\" != 2 ]; then wait_ap_gone"),
                "retirement does not wait for an ordinary hotspot to vanish");
        ok(retire.contains("[ \"${OURS:-0}\" = 1 ] && [ -e \"/proc/sys/net/ipv6"),
                "IPv6 is restored only for the hotspot we disabled it on");
        ok(retire.contains("存在其他热点"), "an unrelated hotspot is never stopped or stripped");
        System.out.println("PASS " + checks + " hotspot-gone handling checks");
    }
}