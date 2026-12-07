package com.proxyTether.session;

import static com.proxyTether.session.Ipv4PrefixSet.Target.*;

public final class Ipv4PrefixSetTest {
    private static int checks;
    private static void expect(boolean result) { if (!result) throw new AssertionError("check " + checks); ++checks; }

    public static void main(String[] args) {
        Ipv4PrefixSet.Builder halves = new Ipv4PrefixSet.Builder();
        halves.put("0.0.0.0/1", VPN);
        halves.put("128.0.0.0/1", VPN);
        Ipv4PrefixSet whole = halves.build();
        expect(whole.vpn.equals(java.util.Collections.singletonList("0.0.0.0/0")));
        expect(whole.direct.isEmpty());

        Ipv4PrefixSet.Builder explicit = new Ipv4PrefixSet.Builder();
        explicit.put("0.0.0.0/0", VPN);
        explicit.put("192.168.0.0/16", DIRECT);
        explicit.put("192.168.10.0/24", BLOCK);
        explicit.put("192.168.10.42/32", VPN);
        Ipv4PrefixSet p = explicit.build();
        expect(p.target("192.168.1.1") == DIRECT);
        expect(p.target("192.168.10.41") == BLOCK);
        expect(p.target("192.168.10.42") == VPN);
        expect(p.target("1.1.1.1") == VPN);
        expect(p.target("255.255.255.255") == VPN);
        expect(p.target("0.0.0.0") == VPN);

        Ipv4PrefixSet.Builder sparse = new Ipv4PrefixSet.Builder();
        sparse.put("1.0.0.0/8", VPN);
        sparse.put("8.0.0.0/7", VPN);
        sparse.put("192.160.0.0/13", VPN);
        Ipv4PrefixSet q = sparse.build();
        expect(q.target("1.1.1.1") == VPN);
        expect(q.target("8.8.8.8") == VPN);
        expect(q.target("192.167.255.255") == VPN);
        expect(q.target("192.168.0.1") == DIRECT);
        expect(q.target("10.1.0.1") == DIRECT);
        expect(!q.equals(whole));
        Ipv4PrefixSet.Builder reordered = new Ipv4PrefixSet.Builder();
        reordered.put("192.160.0.0/13", VPN);
        reordered.put("8.0.0.0/7", VPN);
        reordered.put("1.0.0.0/8", VPN);
        expect(q.equals(reordered.build()));
        for (String bad : new String[]{"1.2.3.4/24", "1.2.3.4/33", "01.2.3.4/32", "10.0.0.0/-1"}) {
            try { new Ipv4PrefixSet.Builder().put(bad, VPN); throw new AssertionError(bad); }
            catch (IllegalArgumentException correct) { ++checks; }
        }
        try { explicit.put("192.168.0.0/16", VPN); throw new AssertionError("accepted ambiguous route"); }
        catch (IllegalArgumentException correct) { ++checks; }
        System.out.println("PASS " + checks + " IPv4 split prefix checks");
    }
}
