package com.proxyTether.session;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Suppress IPv6 only on an owned downstream interface; phone uplinks are untouched.
 * OUTPUT is essential: filtering only FORWARD leaves Android's router advertisements
 * (and DHCPv6 server replies, if present) reaching downstream clients.
 * Does not remove addresses or touch sysctls. Client link-local/cached addresses can remain.
 */
public final class Ipv4OnlyGuard {
    public static final class Rule {
        public final List<String> add, check, remove;
        private Rule(String chain, String direction, String iface, String tag) {
            List<String> tail = new ArrayList<String>();
            Collections.addAll(tail, chain, direction, iface, "-m", "comment", "--comment", tag, "-j", "DROP");
            add = command("-I", tail, true);
            check = command("-C", tail, false);
            remove = command("-D", tail, false);
        }
        private static List<String> command(String op, List<String> tail, boolean index) {
            List<String> command = new ArrayList<String>();
            Collections.addAll(command, "ip6tables", "-w", "2", op, tail.get(0));
            if (index) command.add("1");
            command.addAll(tail.subList(1, tail.size()));
            return Collections.unmodifiableList(command);
        }
    }

    private final List<Rule> rules;
    public final String iface;
    public final int ifindex;
    public final String owner;

    public Ipv4OnlyGuard(String iface, int ifindex, String owner) {
        if (iface == null || !iface.matches("[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}") || ifindex <= 0) {
            throw new IllegalArgumentException("Invalid downstream identity");
        }
        if (owner == null || !owner.matches("[a-f0-9]{12}")) throw new IllegalArgumentException("Invalid owner token");
        this.iface = iface;
        this.ifindex = ifindex;
        this.owner = owner;
        String tag = "pxt4:" + owner + ":" + ifindex;
        List<Rule> r = new ArrayList<Rule>();
        r.add(new Rule("OUTPUT", "-o", iface, tag));
        r.add(new Rule("INPUT", "-i", iface, tag));
        r.add(new Rule("FORWARD", "-i", iface, tag));
        r.add(new Rule("FORWARD", "-o", iface, tag));
        rules = Collections.unmodifiableList(r);
    }

    public List<Rule> rules() { return rules; }

    /** Closed command tokens only, for a single root shell batch. */
    public static String shell(List<String> argv) {
        StringBuilder s = new StringBuilder();
        for (String arg : argv) {
            if (!arg.matches("[A-Za-z0-9_.:/-]+")) throw new IllegalArgumentException("Unsafe command token");
            if (s.length() > 0) s.append(' ');
            s.append(arg);
        }
        return s.toString();
    }

    /** Exact tagged removals only. Never delete an untagged platform/other-app rule. */
    public List<Rule> reverseOrder() {
        List<Rule> reversed = new ArrayList<Rule>(rules);
        Collections.reverse(reversed);
        return Collections.unmodifiableList(reversed);
    }
}
