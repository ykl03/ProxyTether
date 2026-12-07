package com.proxyTether.session;

import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/** Pure admission gate; observes verified facts and never edits kernel state. */
public final class SessionGate {
    /**
     * No VPN package is hardcoded: this module must work with any VPN client. The owner package is
     * supplied by the caller from what the system reported, and the gate only requires that the
     * live VPN still belongs to the same owner for the lifetime of one session.
     */
    private static final long MAX_PROOF_AGE_MS = 3_000;

    public enum State { OFF, STARTING, UNVERIFIED, WAITING_FOR_VPN, VERIFYING_ROUTE, ACTIVE, STOPPING }

    public enum Check {
        AP_LOCAL_ONLY, NO_STOCK_TETHERING, NO_BYPASS_OFFLOAD, IPV4_TERMINAL_DENY,
        IPV6_BLOCKED, LOCAL_INPUT_ISOLATED, EXACT_TUNNEL_FORWARDING, DNS_TUNNEL_ONLY,
        RELEASE_VALIDATED_ON_DEVICE
    }

    private static final Set<Check> GUARD = Set.of(
            Check.AP_LOCAL_ONLY, Check.NO_STOCK_TETHERING, Check.NO_BYPASS_OFFLOAD,
            Check.IPV4_TERMINAL_DENY, Check.IPV6_BLOCKED, Check.LOCAL_INPUT_ISOLATED);
    private static final Set<Check> ROUTE = Set.of(
            Check.EXACT_TUNNEL_FORWARDING, Check.DNS_TUNNEL_ONLY, Check.RELEASE_VALIDATED_ON_DEVICE);

    public record Link(String name, int index) {
        public Link {
            Objects.requireNonNull(name);
            if (!name.matches("[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}") || index <= 0) {
                throw new IllegalArgumentException("Invalid interface identity");
            }
        }
    }

    /** Network handle and ifindex are both needed: a TUN name alone may be reused. */
    public record Vpn(String ownerPackage, int ownerUid, long networkHandle, long incarnation,
                      Link tunnel, boolean usableIpv4, String dnsIpv4) {
        boolean admissible() {
            return ownerPackage != null && !ownerPackage.isEmpty() && ownerPackage.length() <= 200
                    && ownerUid >= 10_000
                    && networkHandle != 0 && incarnation > 0 && tunnel != null
                    && usableIpv4 && isNumericUnicastIpv4(dnsIpv4);
        }
    }

    /** Captured by the sole backend owner after actual readback, not by the UI. */
    public record Evidence(UUID ticket, Link ap, Vpn vpn, long atElapsedMs, Set<Check> checks) {
        public Evidence {
            checks = Set.copyOf(checks);
        }
    }

    /** currentVpn == null means the VPN was lost or no longer reliably observable. */
    public record Observation(UUID ticket, boolean requested, boolean apReleased, Link ap,
                              Vpn currentVpn, long nowElapsedMs) { }

    private SessionGate() { }

    public static State evaluate(Observation o, Evidence e) {
        Objects.requireNonNull(o);
        if (!o.requested()) return o.apReleased() && o.ap() == null ? State.OFF : State.STOPPING;
        if (o.ap() == null || o.ticket() == null) return State.STARTING;
        if (e == null || !o.ticket().equals(e.ticket()) || !o.ap().equals(e.ap())
                || e.atElapsedMs() < 0 || o.nowElapsedMs() < e.atElapsedMs()
                || o.nowElapsedMs() - e.atElapsedMs() > MAX_PROOF_AGE_MS
                || !e.checks().containsAll(GUARD)) {
            return State.UNVERIFIED;
        }
        Vpn live = o.currentVpn();
        if (live == null || !live.admissible() || live.tunnel().index() == o.ap().index()) {
            return State.WAITING_FOR_VPN;
        }
        // Without a hardcoded package, "a different owner than the one this session verified"
        // is how a replaced VPN is detected: that is not the network we captured evidence for.
        if (!live.ownerPackage().equals(e.vpn().ownerPackage())) {
            return State.WAITING_FOR_VPN;
        }
        if (!live.equals(e.vpn()) || !e.checks().containsAll(ROUTE)) return State.VERIFYING_ROUTE;
        return State.ACTIVE;
    }

    private static boolean isNumericUnicastIpv4(String value) {
        if (value == null || value.length() > 15) return false;
        String[] parts = value.split("\\.", -1);
        if (parts.length != 4) return false;
        for (int i = 0; i < parts.length; ++i) {
            if (!parts[i].matches("0|[1-9][0-9]{0,2}")) return false;
            int n = Integer.parseInt(parts[i]);
            if (n > 255 || (i == 0 && (n == 0 || n == 127 || n >= 224))) return false;
        }
        return true;
    }
}
