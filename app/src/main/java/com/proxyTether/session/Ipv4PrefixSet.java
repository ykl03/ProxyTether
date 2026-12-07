package com.proxyTether.session;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/** Canonical longest-prefix partition. Explicit exclusions remain outside the tunnel. */
final class Ipv4PrefixSet {
    private static final int MAX_PREFIXES = 256;
    enum Target { VPN, DIRECT, BLOCK }

    private static final class Node {
        Node zero, one;
        Target target;
    }

    static final class Builder {
        private final Node root = new Node();
        void put(String cidr, Target target) {
            Objects.requireNonNull(target);
            String[] parts = cidr.split("/", -1);
            if (parts.length != 2 || !parts[1].matches("0|[1-9][0-9]?")) throw new IllegalArgumentException("CIDR");
            int bits = Integer.parseInt(parts[1]);
            if (bits > 32) throw new IllegalArgumentException("Prefix length");
            long addr = address(parts[0]);
            long host = (1L << (32 - bits)) - 1;
            if ((addr & host) != 0) throw new IllegalArgumentException("Not a network address");
            Node n = root;
            for (int i = 31; i >= 32 - bits; --i) {
                if ((addr & (1L << i)) == 0) {
                    if (n.zero == null) n.zero = new Node();
                    n = n.zero;
                } else {
                    if (n.one == null) n.one = new Node();
                    n = n.one;
                }
            }
            if (n.target != null && n.target != target) throw new IllegalArgumentException("Ambiguous IPv4 route");
            n.target = target;
        }
        Ipv4PrefixSet build() { return new Ipv4PrefixSet(compact(root, Target.DIRECT)); }
    }

    private static final class Partition {
        final Target uniform;
        final Partition zero, one;
        Partition(Target uniform, Partition zero, Partition one) {
            this.uniform = uniform; this.zero = zero; this.one = one;
        }
    }

    private static Partition compact(Node n, Target inherited) {
        if (n == null) return new Partition(inherited, null, null);
        Target target = n.target == null ? inherited : n.target;
        if (n.zero == null && n.one == null) return new Partition(target, null, null);
        Partition zero = compact(n.zero, target), one = compact(n.one, target);
        return zero.uniform != null && zero.uniform == one.uniform
                ? new Partition(zero.uniform, null, null) : new Partition(null, zero, one);
    }

    final List<String> vpn, direct, block;
    private final Partition root;
    private Ipv4PrefixSet(Partition root) {
        this.root = root;
        List<String> v = new ArrayList<>(), d = new ArrayList<>(), b = new ArrayList<>();
        enumerate(root, 0, 0, v, d, b);
        if (v.size() + d.size() + b.size() > MAX_PREFIXES) {
            throw new IllegalArgumentException("IPv4 partition too large");
        }
        vpn = Collections.unmodifiableList(v);
        direct = Collections.unmodifiableList(d);
        block = Collections.unmodifiableList(b);
    }

    private static void enumerate(Partition part, long addr, int depth,
                                  List<String> v, List<String> d, List<String> b) {
        if (part.uniform == null) {
            enumerate(part.zero, addr, depth + 1, v, d, b);
            enumerate(part.one, addr | (1L << (31 - depth)), depth + 1, v, d, b);
        } else {
            List<String> out = part.uniform == Target.VPN ? v : part.uniform == Target.DIRECT ? d : b;
            out.add(((addr >>> 24) & 255) + "." + ((addr >>> 16) & 255) + "."
                    + ((addr >>> 8) & 255) + "." + (addr & 255) + "/" + depth);
        }
    }

    Target target(String ip) {
        long addr = address(ip);
        Partition p = root;
        for (int bit = 31; p.uniform == null; --bit) p = (addr & (1L << bit)) == 0 ? p.zero : p.one;
        return p.uniform;
    }

    private static long address(String ip) {
        String[] parts = RootScript.ipv4(ip).split("\\.");
        long result = 0;
        for (String part : parts) result = (result << 8) | Integer.parseInt(part);
        return result;
    }

    @Override public boolean equals(Object o) {
        if (!(o instanceof Ipv4PrefixSet)) return false;
        Ipv4PrefixSet p = (Ipv4PrefixSet) o;
        return vpn.equals(p.vpn) && direct.equals(p.direct) && block.equals(p.block);
    }
    @Override public int hashCode() { return Objects.hash(vpn, direct, block); }
}
