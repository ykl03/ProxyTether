package com.proxyTether.session;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

/** Regression for a full-tunnel VPN incorrectly requiring an unused physical uplink. */
public final class FullTunnelUplinkTest {
    private static int checks;
    private static void ok(boolean c) { ++checks; if (!c) throw new AssertionError("check " + checks); }
    public static void main(String[] args) throws Exception {
        Ipv4PrefixSet.Builder b = new Ipv4PrefixSet.Builder();
        b.put("0.0.0.0/0", Ipv4PrefixSet.Target.VPN);
        Ipv4PrefixSet all = b.build();
        String bind = SplitIpv4Rules.bindings(all, null);
        ok(bind.contains("DIRECT_SCOPE=''\n"));
        ok(bind.contains("UP_ID=0\n"));
        RootScript.Plan p = new RootScript.Plan("abcdef123456", "testvpn8", 8, "198.18.0.2", 18399, 17690, 17691, all, null);
        String arm = RootScript.arm(p);
        ok(arm.contains("NAT_COUNT=3\n"));
        ok(arm.contains("FIB_COUNT=1\n"));
        ok(arm.contains("UP_ID=0\n"));
        ok(ProxyReconnect.command(p, 9, 99999).contains("UP_ID=0\n"));
        if (args.length == 1) {
            String script = "#!/system/bin/sh\nset -eu\n" + SplitIpv4Rules.UPLINK_CHECK
                + "dumpsys() { echo UNEXPECTED_DUMPSYS >&2; return 99; }\n"
                + "ip() { echo UNEXPECTED_IP >&2; return 99; }\n"
                + bind + "VPN=testvpn8\nAP=\ncheck_up\necho PASS_FULL_TUNNEL\n"
                + "UP=wrong\nif check_up; then exit 41; fi\nUP=\nUP_ID=8\nif check_up; then exit 42; fi\n"
                + "DIRECT_SCOPE='192.168.0.0/16'\nUP_ID=0\nif check_up; then exit 43; fi\n"
                + "UP=uplink8\nUP_ID=111\nVPN=testvpn8\nAP=ap8\n"
                + "dumpsys() { echo 'Active default network: 111'; }\n"
                + "ip() { [ \"$*\" = '-o link show dev uplink8' ]; }\n"
                + "check_up\necho PASS_MATCHED_SPLIT_UPLINK\n"
                + "UP_ID=112\nif check_up; then exit 44; fi\necho PASS_CHANGED_UPLINK_REFUSED\n";
            Files.write(Paths.get(args[0]), script.getBytes(StandardCharsets.UTF_8));
        }
        System.out.println("PASS " + checks + " full-tunnel uplink regression checks");
    }
}
