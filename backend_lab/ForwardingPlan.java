package com.proxyTether.session;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/** Immutable Android command plan. No device or process operations in this class. */
public final class ForwardingPlan {
    public record Change(String id, List<String> apply, List<String> undo) {
        public Change {
            Objects.requireNonNull(id);
            apply = List.copyOf(apply);
            undo = List.copyOf(undo);
        }
    }

    private final List<Change> guards;
    private final List<Change> routes;
    private final Change gate;
    private final String gateChain;
    private final String allowChain;
    private final int table;
    private static final String V4 = "iptables";
    private static final String V6 = "ip6tables";

    public ForwardingPlan(SessionGate.Link ap, SessionGate.Link tunnel, String gatewayCidr,
                          String dns, String ownerId, int table) {
        Objects.requireNonNull(ap);
        Objects.requireNonNull(tunnel);
        if (ap.index() == tunnel.index() || ap.name().equals(tunnel.name())) {
            throw new IllegalArgumentException("TUN and AP must be distinct");
        }
        if (ownerId == null || !ownerId.matches("[0-9A-F]{12}")) {
            throw new IllegalArgumentException("Invalid ownership token");
        }
        if (table < 18390 || table > 18405) throw new IllegalArgumentException("Reserved ProxyTether candidate range only");
        this.table = table;
        String[] gatewayFields = gatewayCidr.split("/", -1);
        if (gatewayFields.length != 2 || !gatewayFields[1].matches("[0-9]{1,2}")) {
            throw new IllegalArgumentException("Expected canonical IPv4 gateway/prefix");
        }
        int prefix = Integer.parseInt(gatewayFields[1]);
        if (prefix < 16 || prefix > 30) throw new IllegalArgumentException("Unexpected AP prefix size");
        String gateway = gatewayFields[0];
        int gatewayInt = ipv4(gateway);
        // No speculative rules for an OEM-assigned subnet outside the non-public ranges.
        if ((gatewayInt & 0xff000000) != 0x0a000000
                && (gatewayInt & 0xfff00000) != 0xac100000
                && (gatewayInt & 0xffff0000) != 0xc0a80000) {
            throw new IllegalArgumentException("Expected private AP IPv4 subnet");
        }
        int mask = -1 << (32 - prefix);
        int network = gatewayInt & mask;
        if (gatewayInt == network || gatewayInt == (network | ~mask)) {
            throw new IllegalArgumentException("Non-host AP gateway address");
        }
        int dnsInt = ipv4(dns);
        int first = dnsInt >>> 24;
        if (first == 0 || first == 127 || first >= 224 || (dnsInt & mask) == network) {
            throw new IllegalArgumentException("DNS must be an IPv4 endpoint outside hotspot subnet");
        }
        String subnet = asString(network) + "/" + prefix;
        String a = ap.name(), t = tunnel.name();
        String tableName = Integer.toString(table);
        gateChain = "VPT_G_" + ownerId;
        allowChain = "VPT_A_" + ownerId;
        String input = "VPT_I_" + ownerId;
        String tag = "vpt:" + ownerId.toLowerCase(Locale.ROOT);

        var g = new ArrayList<Change>();
        g.add(rule("ap-v4-terminal", "-4", "17800", a, "unreachable"));
        g.add(rule("ap-v6-terminal", "-6", "17800", a, "unreachable"));
        g.add(chain("create-v4-gate", gateChain));
        g.add(filter("initial-closed-gate", V4, "-A", gateChain, "-j", "DROP"));
        g.add(filter("hook-ap-ingress", V4, "-I", "FORWARD", "1", "-i", a,
                "-m", "comment", "--comment", tag, "-j", gateChain));
        g.add(filter("hook-ap-egress", V4, "-I", "FORWARD", "1", "-o", a,
                "-m", "comment", "--comment", tag, "-j", gateChain));
        g.add(chain("create-v4-input", input));
        g.add(filter("allow-ap-dhcp", V4, "-A", input, "-p", "udp", "--sport", "68",
                "--dport", "67", "-j", "ACCEPT"));
        g.add(filter("deny-other-ap-input", V4, "-A", input, "-j", "DROP"));
        g.add(filter("hook-ap-v4-input", V4, "-I", "INPUT", "1", "-i", a,
                "-m", "comment", "--comment", tag, "-j", input));
        for (String hook : List.of("INPUT", "FORWARD")) {
            g.add(filter("deny-v6-" + hook, V6, "-I", hook, "1", "-i", a,
                    "-m", "comment", "--comment", tag, "-j", "DROP"));
        }
        g.add(filter("deny-v6-return", V6, "-I", "FORWARD", "1", "-o", a,
                "-m", "comment", "--comment", tag, "-j", "DROP"));
        guards = List.copyOf(g);

        var r = new ArrayList<Change>();
        r.add(chain("create-allow-chain", allowChain));
        r.add(filter("allow-only-ap-to-tun", V4, "-A", allowChain, "-i", a, "-o", t,
                "-s", subnet, "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED,RELATED", "-j", "ACCEPT"));
        r.add(filter("allow-only-tun-replies", V4, "-A", allowChain, "-i", t, "-o", a,
                "-d", subnet, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"));
        r.add(filter("deny-any-other-forward", V4, "-A", allowChain, "-j", "DROP"));
        r.add(new Change("private-tun-default", List.of("ip", "-4", "route", "add", "table", tableName,
                "default", "dev", t, "scope", "link"), List.of("ip", "-4", "route", "del", "table", tableName,
                "default", "dev", t, "scope", "link")));
        r.add(rule("select-private-tun-table", "-4", "17700", a, "lookup", tableName));
        r.add(fw("tun-only-masquerade", V4, "nat", "-I", "POSTROUTING", "1", "-s", subnet, "-o", t,
                "-m", "comment", "--comment", tag, "-j", "MASQUERADE"));
        for (String proto : List.of("tcp", "udp")) {
            r.add(fw("gateway-dns-" + proto, V4, "nat", "-I", "PREROUTING", "1", "-i", a,
                    "-s", subnet, "-d", gateway, "-p", proto, "--dport", "53",
                    "-m", "comment", "--comment", tag, "-j", "DNAT", "--to-destination", dns));
        }
        routes = List.copyOf(r);
        gate = new Change("activate-one-ipv4-gate",
                List.of(V4, "-w", "2", "-R", gateChain, "1", "-j", allowChain),
                List.of(V4, "-w", "2", "-R", gateChain, "1", "-j", "DROP"));
    }

    public List<Change> guards() { return guards; }
    public List<Change> routes() { return routes; }
    public Change gate() { return gate; }
    public String gateChain() { return gateChain; }
    public String allowChain() { return allowChain; }
    public int table() { return table; }

    private static Change chain(String id, String name) {
        return new Change(id, List.of(V4, "-w", "2", "-N", name), List.of(V4, "-w", "2", "-X", name));
    }

    private static Change filter(String id, String family, String... args) {
        return fw(id, family, null, args);
    }

    private static Change fw(String id, String family, String table, String... args) {
        var apply = new ArrayList<>(List.of(family, "-w", "2"));
        if (table != null) apply.addAll(List.of("-t", table));
        var undo = new ArrayList<>(apply);
        apply.addAll(List.of(args));
        undo.addAll(List.of("-D", args[1]));
        for (int i = args[0].equals("-I") ? 3 : 2; i < args.length; ++i) undo.add(args[i]);
        return new Change(id, apply, undo);
    }

    private static Change rule(String id, String family, String priority, String ap, String... verdict) {
        var cmd = new ArrayList<>(List.of("ip", family, "rule", "add", "priority", priority, "iif", ap));
        cmd.addAll(List.of(verdict));
        var undo = new ArrayList<>(cmd);
        undo.set(3, "del");
        return new Change(id, cmd, undo);
    }

    private static int ipv4(String value) {
        if (value == null || value.length() > 15) throw new IllegalArgumentException("Expected dotted IPv4 address");
        String[] octets = value.split("\\.", -1);
        if (octets.length != 4) throw new IllegalArgumentException("Expected dotted IPv4 address");
        int address = 0;
        for (String octet : octets) {
            if (!octet.matches("0|[1-9][0-9]{0,2}")) throw new IllegalArgumentException("Non-canonical IPv4 address");
            int n = Integer.parseInt(octet);
            if (n > 255) throw new IllegalArgumentException("IPv4 octet exceeds 255");
            address = (address << 8) | n;
        }
        return address;
    }

    private static String asString(int ip) {
        return (ip >>> 24) + "." + ((ip >>> 16) & 255) + "." + ((ip >>> 8) & 255) + "." + (ip & 255);
    }
}
