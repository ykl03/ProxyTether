package com.proxyTether.session;

/** Locks the split transaction's safety invariants so a later edit cannot quietly weaken them. */
public final class SplitScriptTest {
    private static int checks;
    private static void ok(boolean c, String what) { if (!c) throw new AssertionError(checks + ": " + what); ++checks; }

    private static Ipv4PrefixSet scope() {
        Ipv4PrefixSet.Builder b = new Ipv4PrefixSet.Builder();
        b.put("0.0.0.0/0", Ipv4PrefixSet.Target.VPN);
        for (String c : new String[]{"10.0.0.0/8", "192.168.0.0/16", "224.0.0.0/4"}) {
            b.put(c, Ipv4PrefixSet.Target.DIRECT);
        }
        return b.build();
    }

    public static void main(String[] args) {
        Ipv4PrefixSet s = scope();
        ProxyNetworkProfile.Physical up = new ProxyNetworkProfile.Physical(114, "rmnet_data4", "10.88.133.173");
        RootScript.Plan split = new RootScript.Plan("abcdef123456", "tun0", 73, "1.1.1.1",
                18399, 17690, 17691, s, up);
        String arm = RootScript.arm(split);

        ok(!arm.contains("route add table \"$TBL\" default"), "split arm installs no blanket default route");
        ok(arm.contains("proto 99"), "its private routes are protocol tagged");
        ok(arm.contains("DIRECT_SCOPE="), "the complement set is explicit");
        ok(arm.contains("check_up"), "the physical uplink is re-verified");
        ok(arm.contains("Active default network"), "uplink identity comes from ConnectivityService");
        ok(arm.contains("split_filter \"$VPN\" $VPN_SCOPE"), "vpn prefixes are matched against the vpn interface");
        ok(arm.contains("split_filter \"$UP\" $DIRECT_SCOPE"), "complement prefixes are matched against the uplink");
        ok(arm.contains("-o \"$split_if\"") && arm.contains("-i \"$split_if\""), "both directions constrain the interface");
        ok(arm.contains("fw_stage iptables-restore iptables filter allow_v4")
                && arm.contains("\"$fw_restore\" --noflush -w 2"), "split ACL batch preserves Android tables");
        ok(arm.contains("if ! command -v \"$fw_restore\"") && arm.contains("fw_mode=single"),
                "missing restore falls back to individual appends");
        ok(arm.contains("NAT_COUNT=4"), "complement traffic gets its own masquerade");
        ok(arm.contains("-I POSTROUTING 1"), "the direct masquerade is scoped by outgoing interface");
        ok(arm.contains("dumpsys connectivity 2>/dev/null | sed"), "uplink check pipes the dump instead of storing it");
        ok(!arm.contains("printf '%s\\n' \"$links\""), "no large dump is re-expanded as an argument");
        ok(!arm.contains("links=$(dumpsys connectivity)"), "the dump is never held in a variable");
        ok(arm.contains("route show table \"$TBL\" | digest"), "the FIB digest is computed from a pipe");
        ok(arm.indexOf("check_up || die") < arm.indexOf("STEP start-hotspot"), "uplink is checked before disturbing the hotspot");
        ok(arm.lastIndexOf("check_up") > arm.indexOf("STEP verify"), "and re-checked before the gate opens");
        ok(arm.indexOf("STEP open-gate") > arm.indexOf("STEP verify"), "open-gate stays last");
        ok(arm.contains("VPN_PREFIXES=") && arm.contains("分流路由与记录不符"), "rollback removes only tagged routes");
        // The flag must be set BEFORE the hotspot command, so a half-started hotspot is still
        // cleaned up by the rollback rather than being left as an untracked isolation AP.
        ok(arm.contains("STARTED_LOCAL"), "rollback tracks whether this transaction opened the hotspot");
        ok(arm.indexOf("STARTED_LOCAL=1") < arm.indexOf("start-lohs"), "the flag precedes the hotspot command");

        RootScript.Plan legacy = new RootScript.Plan("abcdef123456", "tun0", 73, "1.1.1.1",
                18399, 17690, 17691);
        String legacyArm = RootScript.arm(legacy);
        ok(legacyArm.contains("route add table \"$TBL\" default"), "legacy plans still work");
        // The removal helper is shared, so presence of the literal proves nothing; what matters
        // is that a legacy plan installs no protocol-tagged route and no split ACL.
        ok(!legacyArm.contains("route add table \"$TBL\" \"$p\" dev"), "legacy plans install no split routes");
        ok(!legacyArm.contains("split_filter"), "legacy plans install no split filter");
        ok(legacyArm.contains("FIB_COUNT=1") && legacyArm.contains("NAT_COUNT=3"), "legacy counts stay at 1 route / 3 nat");

        try {
            new RootScript.Plan("abcdef123456", "tun0", 73, "1.1.1.1", 18399, 17690, 17691, s, null);
            throw new AssertionError("accepted a complement set without a verified uplink");
        } catch (IllegalArgumentException expected) { ++checks; }
        try {
            new RootScript.Plan("abcdef123456", "tun0", 73, "1.1.1.1", 18399, 17690, 17691, s,
                    new ProxyNetworkProfile.Physical(114, "tun0", null));
            throw new AssertionError("accepted an uplink equal to the tunnel");
        } catch (IllegalArgumentException expected) { ++checks; }
        try {
            new RootScript.Plan("abcdef123456", "tun0", 73, "1.1.1.1", 18399, 17690, 17691,
                    new Ipv4PrefixSet.Builder().build(), null);
            throw new AssertionError("accepted an empty scope");
        } catch (IllegalArgumentException expected) { ++checks; }

        String resume = ProxyReconnect.command(split, 74, 99_999);
        ok(resume.contains("exact SPLIT=1"), "resume requires the split marker");
        ok(resume.contains("FIB_HASH") && resume.contains("ALLOW_HASH") && resume.contains("NAT_HASH"),
                "resume compares the committed digests");
        ok(!resume.contains("replace"), "resume never replaces a route");
        ok(resume.lastIndexOf("-j PXT4_A4") > resume.lastIndexOf("identity; check_up"), "resume reopens only after the final checks");

        System.out.println("PASS " + checks + " split transaction invariants");
    }
}