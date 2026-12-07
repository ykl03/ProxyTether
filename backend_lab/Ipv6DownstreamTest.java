package com.proxyTether.session;

import java.util.List;

/** Offline checks for the downstream IPv6 disable. Fixtures are verbatim PD2520 output. */
public final class Ipv6DownstreamTest {
    private static int checks;

    /* Verbatim `ip -6 -o addr show` lines captured on PD2520 with the hotspot up. */
    private static final String WITH_GLOBAL =
            "76: ap_br_wlan2    inet6 2409:8929:1e2d:8152::bb/64 scope global \\       valid_lft forever preferred_lft forever\n"
            + "76: ap_br_wlan2    inet6 fe80::8ce8:cbff:fe00:dd9e/64 scope link \\       valid_lft forever preferred_lft forever\n";

    /* Same interface after disable_ipv6=1: the global /64 is gone, fe80:: remains. */
    private static final String LINK_ONLY =
            "76: ap_br_wlan2    inet6 fe80::8ce8:cbff:fe00:dd9e/64 scope link \\       valid_lft forever preferred_lft forever\n";

    private static void ok(boolean result, String what) {
        if (!result) throw new AssertionError("check " + checks + ": " + what);
        ++checks;
    }

    public static void main(String[] args) {
        Ipv6Downstream guard = new Ipv6Downstream("ap_br_wlan2", "b04d1f18a0c3");

        ok(guard.disableCommand().equals("echo 1 > /proc/sys/net/ipv6/conf/ap_br_wlan2/disable_ipv6"),
                "write is scoped to the one interface");
        ok(!guard.disableCommand().contains("/all/"), "never conf/all");
        ok(!guard.disableCommand().contains("/default/"), "never conf/default");
        ok(guard.restoreCommand(0).equals("echo 0 > /proc/sys/net/ipv6/conf/ap_br_wlan2/disable_ipv6"),
                "restore writes the recorded value");
        ok(guard.restoreCommand(1).endsWith("disable_ipv6"), "restore accepts 1 as recorded");
        for (int bad : new int[]{-1, 2, 99, Integer.MIN_VALUE}) {
            try { guard.restoreCommand(bad); throw new AssertionError("bad original accepted"); }
            catch (IllegalArgumentException expected) { ++checks; }
        }

        ok(Ipv6Downstream.parseFlag("1\n") == 1, "flag 1");
        ok(Ipv6Downstream.parseFlag("0") == 0, "flag 0");
        ok(Ipv6Downstream.parseFlag(" 1 \r\n") == 1, "flag tolerates surrounding space");
        for (String bad : new String[]{null, "", "2", "-1", "1 0", "1\n0", "true", "01"}) {
            try { Ipv6Downstream.parseFlag(bad); throw new AssertionError("bad flag accepted: " + bad); }
            catch (IllegalStateException expected) { ++checks; }
        }

        List<String> before = guard.globalAddresses(WITH_GLOBAL);
        ok(before.size() == 1 && before.get(0).equals("2409:8929:1e2d:8152::bb/64"),
                "detects the real global prefix");
        ok(guard.globalAddresses(LINK_ONLY).isEmpty(), "link-local alone is not a global prefix");

        // Empty output is a legitimate "no addresses" answer (checked() already proved exit 0);
        // only unparseable content is refused.
        ok(guard.globalAddresses("").isEmpty(), "empty dump means no addresses, not an error");
        for (String bad : new String[]{null, "garbage", "1: lo inet 127.0.0.1/8 scope host",
                "76: ap_br_wlan2 inet6 scope global"}) {
            try { guard.globalAddresses(bad); throw new AssertionError("bad dump accepted: " + bad); }
            catch (IllegalStateException expected) { ++checks; }
        }

        // Addresses on a different interface must not be attributed to this one.
        ok(guard.globalAddresses(
                "28: rmnet_data4    inet6 2409:8929:1e2d:8152:a8b8:cff:fec8:cbc1/64 scope global dynamic\n")
                .isEmpty(), "uplink prefix is not the downstream");

        guard.requireDisabled("1\n", LINK_ONLY);
        ++checks;
        int rejected = 0;
        for (Object[] sample : new Object[][]{
                {"0\n", LINK_ONLY},          // flag not applied
                {"1\n", WITH_GLOBAL},        // flag set but the /64 is still assigned
                {"1\n", ""}                  // no addresses at all: still valid, prefix gone
        }) {
            boolean shouldPass = "1\n".equals(sample[0]) && "".equals(sample[1]);
            try {
                guard.requireDisabled((String) sample[0], (String) sample[1]);
                if (!shouldPass) throw new AssertionError("stale state accepted: " + sample[1]);
                ++checks;
            } catch (IllegalStateException expected) {
                if (shouldPass) throw new AssertionError("clean state rejected");
                ++rejected;
                ++checks;
            }
        }
        ok(rejected == 2, "both stale combinations rejected");

        for (String bad : new String[]{"", "ap;id", "ap test", "abcdefghijklmnop", "ap\n0",
                "ap$(id)", "ap`id`", "../etc", "ap/../x"}) {
            try { new Ipv6Downstream(bad, "b04d1f18a0c3"); throw new AssertionError("bad iface accepted: " + bad); }
            catch (IllegalArgumentException expected) { ++checks; }
        }
        // Uppercase is a legal kernel interface name and safe here: the path is built from a
        // name that cannot contain shell metacharacters.
        ok(new Ipv6Downstream("AP_BR", "b04d1f18a0c3").iface.equals("AP_BR"), "uppercase iface allowed");
        for (String bad : new String[]{"", "nothex!!!!!!", "b04d1f18a0c", "B04D1F18A0C3"}) {
            try { new Ipv6Downstream("ap_br_wlan2", bad); throw new AssertionError("bad owner accepted: " + bad); }
            catch (IllegalArgumentException expected) { ++checks; }
        }

        System.out.println("PASS " + checks + " downstream IPv6 disable checks");
    }
}