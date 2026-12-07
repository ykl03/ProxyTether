package com.proxyTether.session;

import java.util.EnumSet;
import java.util.Set;
import java.util.UUID;

import static com.proxyTether.session.SessionGate.State.*;

public final class SessionGateTest {
    private static final UUID T = UUID.randomUUID();
    private static final SessionGate.Link AP = new SessionGate.Link("ap0", 73);
    private static final SessionGate.Link TUN = new SessionGate.Link("tun0", 32);
    private static final SessionGate.Vpn VPN = vpn("com.example.vpnclient", 10_000, 18, 1, TUN, true, "172.19.0.2");
    private static final Set<SessionGate.Check> ALL = EnumSet.allOf(SessionGate.Check.class);
    private static final long NOW = 100_000;
    private static int count;

    private static SessionGate.Vpn vpn(String p, int uid, long h, long gen, SessionGate.Link link,
                                       boolean ipv4, String dns) {
        return new SessionGate.Vpn(p, uid, h, gen, link, ipv4, dns);
    }

    private static SessionGate.Observation live(SessionGate.Vpn v) {
        return new SessionGate.Observation(T, true, false, AP, v, NOW);
    }

    private static SessionGate.Evidence proof(UUID t, SessionGate.Link ap, SessionGate.Vpn v,
                                              long time, Set<SessionGate.Check> checks) {
        return new SessionGate.Evidence(t, ap, v, time, checks);
    }

    private static void expect(String name, SessionGate.Observation observation,
                               SessionGate.Evidence proof, SessionGate.State expected) {
        SessionGate.State actual = SessionGate.evaluate(observation, proof);
        if (actual != expected) throw new AssertionError(name + ": " + actual + " != " + expected);
        ++count;
    }

    public static void main(String[] args) {
        SessionGate.Evidence good = proof(T, AP, VPN, NOW - 10, ALL);
        expect("accepted fresh readback", live(VPN), good, ACTIVE);
        expect("lost VPN", live(null), good, WAITING_FOR_VPN);
        expect("unknown guard", live(VPN), null, UNVERIFIED);
        expect("stale proof", live(VPN), proof(T, AP, VPN, NOW - 3001, ALL), UNVERIFIED);
        expect("future proof", live(VPN), proof(T, AP, VPN, NOW + 1, ALL), UNVERIFIED);
        expect("previous session", live(VPN), proof(UUID.randomUUID(), AP, VPN, NOW, ALL), UNVERIFIED);
        expect("AP deleted and reused", live(VPN), proof(T, new SessionGate.Link("ap0", 70), VPN, NOW, ALL), UNVERIFIED);
        for (SessionGate.Check missing : SessionGate.Check.values()) {
            var checks = EnumSet.allOf(SessionGate.Check.class);
            checks.remove(missing);
            var want = switch (missing) {
                case EXACT_TUNNEL_FORWARDING, DNS_TUNNEL_ONLY, RELEASE_VALIDATED_ON_DEVICE -> VERIFYING_ROUTE;
                default -> UNVERIFIED;
            };
            expect(missing.name(), live(VPN), proof(T, AP, VPN, NOW, checks), want);
        }
        expect("VPN interface name reuse", live(vpn("com.example.vpnclient", 10_000, 18, 1,
                new SessionGate.Link("tun0", 37), true, "172.19.0.2")), good, VERIFYING_ROUTE);
        expect("VPN generation changed", live(vpn("com.example.vpnclient", 10_000, 18, 2, TUN, true, "172.19.0.2")), good, VERIFYING_ROUTE);
        expect("DNS changed", live(vpn("com.example.vpnclient", 10_000, 18, 1, TUN, true, "172.19.0.3")), good, VERIFYING_ROUTE);
        expect("wrong owner", live(vpn("other.vpn", 10_000, 18, 1, TUN, true, "172.19.0.2")), good, WAITING_FOR_VPN);
        expect("owner not observable", live(vpn("com.example.vpnclient", -1, 18, 1, TUN, true, "172.19.0.2")), good, WAITING_FOR_VPN);
        expect("no usable IPv4", live(vpn("com.example.vpnclient", 10_000, 18, 1, TUN, false, "172.19.0.2")), good, WAITING_FOR_VPN);
        expect("VPN AP loop", live(vpn("com.example.vpnclient", 10_000, 18, 1, AP, true, "172.19.0.2")), good, WAITING_FOR_VPN);
        for (String invalid : new String[]{null,"127.0.0.1","404.0.0.1","0.0.0.0","::1","224.1.2.3","010.0.0.1","example.com"}) {
            expect("invalid DNS: " + invalid, live(vpn("com.example.vpnclient", 10_000, 18, 1, TUN, true, invalid)), good, WAITING_FOR_VPN);
        }
        expect("startup without downstream", new SessionGate.Observation(T, true, false, null, VPN, NOW), null, STARTING);
        expect("stop has precedence over previous success", new SessionGate.Observation(T, false, false, AP, VPN, NOW), good, STOPPING);
        expect("confirmed release", new SessionGate.Observation(T, false, true, null, VPN, NOW), good, OFF);
        System.out.println("PASS " + count + " session-state checks");
    }
}
