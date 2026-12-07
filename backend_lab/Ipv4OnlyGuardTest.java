package com.proxyTether.session;

import java.util.List;

public final class Ipv4OnlyGuardTest {
    public static void main(String[] args) {
        Ipv4OnlyGuard guard = new Ipv4OnlyGuard("ap_test", 42, "b04d1f18a0c3");
        int tests = 0;
        if (guard.rules().size() != 4) throw new AssertionError("four hooks required");
        ++tests;
        for (Ipv4OnlyGuard.Rule r : guard.rules()) {
            if (!r.add.get(3).equals("-I") || !r.add.get(5).equals("1")) throw new AssertionError("top of chain");
            if (!r.check.contains("-C") || !r.remove.contains("-D")) throw new AssertionError("reversible");
            if (!r.add.contains("ap_test") || !r.add.contains("pxt4:b04d1f18a0c3:42")) throw new AssertionError("ownership");
            if (!r.add.contains("DROP") || r.add.contains("REJECT")) throw new AssertionError("IPv6-only suppression policy");
            if (r.add.contains("wlan0") || r.add.contains("tun0")) throw new AssertionError("no uplink references");
            Ipv4OnlyGuard.shell(r.add); Ipv4OnlyGuard.shell(r.check); Ipv4OnlyGuard.shell(r.remove);
            tests += 5;
        }
        if (!guard.rules().get(0).add.contains("OUTPUT")) throw new AssertionError("RA must be blocked first");
        ++tests;
        if (guard.reverseOrder().get(3) != guard.rules().get(0)) throw new AssertionError("withdraw OUTPUT guard last");
        ++tests;
        for (String bad : new String[]{"", "ap;id", "ap test", "abcdefghijklmnop", "ap\n0"}) {
            try { new Ipv4OnlyGuard(bad,42,"b04d1f18a0c3"); throw new AssertionError("bad iface accepted"); }
            catch (IllegalArgumentException expected) { ++tests; }
        }
        try { Ipv4OnlyGuard.shell(List.of("sh", "-c", "ip6tables;id")); throw new AssertionError("bad token accepted"); }
        catch (IllegalArgumentException expected) { ++tests; }
        System.out.println("PASS " + tests + " IPv4-only guard ownership/rollback checks");
        if (args.length != 0 && args[0].equals("commands")) {
            for (Ipv4OnlyGuard.Rule r : guard.rules()) System.out.println("ADD " + Ipv4OnlyGuard.shell(r.add));
            for (Ipv4OnlyGuard.Rule r : guard.rules()) System.out.println("CHECK " + Ipv4OnlyGuard.shell(r.check));
            for (Ipv4OnlyGuard.Rule r : guard.reverseOrder()) System.out.println("DEL " + Ipv4OnlyGuard.shell(r.remove));
        }
    }
}
