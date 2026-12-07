package com.proxyTether.session;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

/** Locks the physical-uplink parse against the real PD2520 dump and against hostile variants. */
public final class PhysicalUplinkTest {
    private static int checks;
    private static void ok(boolean c, String what) { if (!c) throw new AssertionError(checks + ": " + what); ++checks; }

    public static void main(String[] args) throws Exception {
        String dump = new String(Files.readAllBytes(Paths.get(args[0])), StandardCharsets.UTF_8);

        String[] real = ProxyNetworkProfile.parseDefaultNetwork(dump, "tun0");
        ok(real[0].matches("[0-9]{1,5}"), "real dump yields a numeric default netId");
        ok(real[1].matches("[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}"), "real dump yields a valid interface name");
        ok(!real[1].startsWith("tun"), "the resolved uplink is not a tunnel interface");
        ok(dump.contains("InterfaceName: " + real[1]), "the interface really appears in the dump");

        expectFailure(dump.replaceFirst("(?m)^Active default network: .*$", ""), "tun0", "no default network line");
        expectFailure(dump.replaceFirst("(?m)^Active default network: [0-9]+$", "Active default network: 999"), "tun0",
                "default netId with no matching agent");
        expectFailure(dump, real[1], "the uplink must not equal the VPN interface");
        expectFailure(null, "tun0", "a null dump is refused");

        String noNotVpn = dump.replace("NOT_VPN", "VPNONLY");
        expectFailure(noNotVpn, "tun0", "a default network that is itself a VPN is refused");

        // Route parsing: Android stores mobile defaults in a per-interface table, so a
        // search limited to "main" silently finds nothing. These lock the table-agnostic lookup.
        String routes = new String(Files.readAllBytes(Paths.get(args[1])), StandardCharsets.UTF_8)
                .replace("\uFEFF", ""); // Windows capture artefact, not present in real dumps
        ok(routes.contains(" table rmnet_"), "fixture really has a per-interface default table");
        String gw = ProxyNetworkProfile.parseGateway(routes, real[1]);
        ok(gw != null && gw.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}"), "gateway resolves to a dotted quad");
        ok(routes.contains("default via " + gw + " dev " + real[1]), "that gateway really belongs to the uplink");
        expectGwFailure(routes, "tun0", "the tunnel interface has no default route");
        expectGwFailure(routes, "no_such_if", "an unknown interface has no default route");
        // An on-link default (no gateway) is legal for some uplinks and must yield null, not fail.
        String onlink = routes.replace("default via " + gw + " dev " + real[1], "default dev " + real[1]);
        ok(ProxyNetworkProfile.parseGateway(onlink, real[1]) == null, "an on-link default parses as null gateway");
        // Two different gateways on one interface is ambiguous and must be refused.
        String ambiguous = routes + "default via 203.0.113.9 dev " + real[1] + "\n";
        expectGwFailure(ambiguous, real[1], "two different gateways are ambiguous");

        System.out.println("PASS " + checks + " physical uplink parse checks");
    }

    private static void expectGwFailure(String routes, String iface, String what) {
        try {
            ProxyNetworkProfile.parseGateway(routes, iface);
            throw new AssertionError(checks + ": accepted " + what);
        } catch (IllegalStateException expected) { ++checks; }
    }

    private static void expectFailure(String dump, String vpnIface, String what) {
        try {
            ProxyNetworkProfile.parseDefaultNetwork(dump, vpnIface);
            throw new AssertionError(checks + ": accepted " + what);
        } catch (IllegalStateException expected) { ++checks; }
    }
}