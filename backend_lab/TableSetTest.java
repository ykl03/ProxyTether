package com.proxyTether.session;

/**
 * Regression for the PD2520 kernel gap found on-device: {@code ip6tables -t nat} does not
 * exist ("Table does not exist"), and the old requireFresh() iterated
 * {v4,v6} x {filter,nat}, so every arm and every retirement aborted before touching a rule.
 *
 * <p>The fix restricts owned tables to those the transaction actually writes:
 * v4/filter, v4/nat, v6/filter. This test pins that contract using the exact failure the
 * device produced, so the missing ip6 nat table can never again block the whole feature.
 */
public final class TableSetTest {
    private static int checks;

    private static void ok(boolean result, String what) {
        if (!result) throw new AssertionError("check " + checks + ": " + what);
        ++checks;
    }

    /** Verbatim device error for the absent IPv6 nat table. */
    private static final String V6_NAT_MISSING =
            "ip6tables v1.8.11 (legacy): can't initialize ip6tables table `nat': "
            + "Table does not exist (do you need to insmod?)\n"
            + "Perhaps ip6tables or your kernel needs to be upgraded.\n";

    public static void main(String[] args) throws Exception {
        // Drive the private probe through reflection so the contract is tested as shipped.
        RuntimeForwarding.Root device = command -> {
            if (command.equals("ip6tables -w 2 -t nat -S")) {
                return new RuntimeForwarding.Reply(3, V6_NAT_MISSING);
            }
            if (command.startsWith("ip6tables -w 2 -t filter")) {
                return new RuntimeForwarding.Reply(0, "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n");
            }
            if (command.startsWith("iptables -w 2 -t filter")) {
                return new RuntimeForwarding.Reply(0, "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n");
            }
            if (command.startsWith("iptables -w 2 -t nat")) {
                return new RuntimeForwarding.Reply(0, "-P PREROUTING ACCEPT\n-P POSTROUTING ACCEPT\n");
            }
            return new RuntimeForwarding.Reply(1, "unexpected: " + command);
        };

        RuntimeForwarding runtime = new RuntimeForwarding(null, device);
        java.lang.reflect.Method exists =
                RuntimeForwarding.class.getDeclaredMethod("tableExists", String.class, String.class);
        exists.setAccessible(true);

        ok(Boolean.TRUE.equals(exists.invoke(runtime, "iptables -w 2", "filter")), "v4 filter present");
        ok(Boolean.TRUE.equals(exists.invoke(runtime, "iptables -w 2", "nat")), "v4 nat present");
        ok(Boolean.TRUE.equals(exists.invoke(runtime, "ip6tables -w 2", "filter")), "v6 filter present");
        ok(Boolean.FALSE.equals(exists.invoke(runtime, "ip6tables -w 2", "nat")),
                "v6 nat correctly reported missing on this kernel");

        // The owned-table set must never include v6/nat: including it is exactly the bug.
        java.lang.reflect.Field tables =
                RuntimeForwarding.class.getDeclaredField("OWNED_TABLES");
        tables.setAccessible(true);
        String[][] owned = (String[][]) tables.get(null);
        ok(owned.length == 3, "three owned tables, got " + owned.length);
        boolean v6Nat = false, v6Filter = false, v4Filter = false, v4Nat = false;
        for (String[] entry : owned) {
            if (entry[0].contains("ip6tables") && entry[1].equals("nat")) v6Nat = true;
            if (entry[0].contains("ip6tables") && entry[1].equals("filter")) v6Filter = true;
            if (entry[0].contains("iptables") && !entry[0].contains("ip6") && entry[1].equals("filter")) v4Filter = true;
            if (entry[0].contains("iptables") && !entry[0].contains("ip6") && entry[1].equals("nat")) v4Nat = true;
        }
        ok(!v6Nat, "ip6tables nat must never be scanned");
        ok(v6Filter, "ip6tables filter is required for the IPv6 DROP guards");
        ok(v4Filter && v4Nat, "v4 filter and nat are required");

        System.out.println("PASS " + checks + " owned-table set checks (device kernel gap)");
    }
}