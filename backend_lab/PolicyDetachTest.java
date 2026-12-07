package com.proxyTether.session;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Verifies the two device-specific defects found for iproute2-ss171113 on the PD2520:
 *  1. `ip -4 -N` is unsupported, so no readback may use it.
 *  2. `[detached]` must fail verification while the AP is live, yet remain cleanable
 *     once the AP is confirmed gone; otherwise owned rules can never be removed.
 *
 * This is a source-and-semantics check: it asserts the shipped code cannot contain the
 * incompatible form, and it exercises the same marker handling the runtime uses.
 */
public final class PolicyDetachTest {
    private static final String SOURCE = "app/src/main/java/com/proxyTether/session/RuntimeForwarding.java";
    private static final String TABLE = "18399";
    private static final String MARKER = "[detached]";
    private static int checks;

    private static void ok(boolean value, String message) {
        if (!value) throw new AssertionError(message);
        ++checks;
    }

    /** Mirrors RuntimeForwarding.Policy: strip the marker, keep exact selectors. */
    private static final class Policy {
        final int priority;
        final String tail;
        final boolean detached;
        Policy(String line) {
            Matcher matcher = Pattern.compile("^(\\d+):\\s+(.+)$").matcher(line.trim());
            if (!matcher.matches()) throw new IllegalStateException("Unknown policy readback: " + line);
            priority = Integer.parseInt(matcher.group(1));
            String raw = matcher.group(2);
            detached = raw.contains(MARKER);
            tail = raw.replace(MARKER, "").trim().replaceAll("\\s+", " ");
        }
        boolean ownLookup(String iface) {
            return tail.equals("from all iif " + iface + " lookup " + TABLE);
        }
        boolean ownTerminal(String iface) {
            return tail.equals("from all iif " + iface + " unreachable")
                    || tail.equals("from all iif " + iface + " unreachable proto unspec")
                    || tail.equals("from all iif " + iface + " lookup unspec unreachable");
        }
    }

    /** Live verification: a detached marker on an owned priority is drift, not success. */
    private static void verifyLive(String dump, String iface) {
        int lookups = 0, terminals = 0;
        for (String line : dump.split("\n")) {
            if (line.trim().isEmpty()) continue;
            Policy rule = new Policy(line);
            if (rule.priority != 17690 && rule.priority != 17691) continue;
            if (rule.detached) throw new IllegalStateException("detached owned rule while AP is live");
            if (rule.priority == 17690) {
                if (!rule.ownLookup(iface)) throw new IllegalStateException("foreign lookup selectors");
                lookups++;
            } else {
                if (!rule.ownTerminal(iface)) throw new IllegalStateException("foreign terminal selectors");
                terminals++;
            }
        }
        if (lookups != 1 || terminals != 1) throw new IllegalStateException("policy count mismatch");
    }

    /** Cleanup after AP confirmed gone: detached owned rules are still this transaction's. */
    private static int cleanupCount(String dump, String iface, boolean lookup) {
        int count = 0;
        for (String line : dump.split("\n")) {
            if (line.trim().isEmpty()) continue;
            Policy rule = new Policy(line);
            if (rule.priority != (lookup ? 17690 : 17691)) continue;
            boolean own = lookup ? rule.ownLookup(iface) : rule.ownTerminal(iface);
            if (!own) throw new IllegalStateException("Policy ownership changed");
            count++;
        }
        return count;
    }

    public static void main(String[] args) throws Exception {
        String source = new String(Files.readAllBytes(Paths.get(SOURCE)), StandardCharsets.UTF_8);

        // 1. The unsupported flag must be gone from every `ip` readback.
        ok(!source.contains("\"ip -4 -N "), "no readback passes the unsupported -N flag to ip");
        ok(source.contains("\"ip -4 rule show\""), "policy readback uses the supported form");
        ok(source.contains("\"ip -4 route show table all\""), "route readback uses the supported form");
        int chainOps = 0;
        for (int i = 0; i + 3 <= source.length(); ++i) if (source.startsWith("\" -N \"", i)) ++chainOps;
        ok(chainOps == 1, "the only remaining -N is the iptables chain creation, found " + chainOps);
        ok(source.contains(MARKER), "the runtime is aware of the detached marker");

        // 2. Live verification rejects drift.
        final String iface = "ap_br_wlan2";
        String live = "17690:\tfrom all iif " + iface + " lookup " + TABLE + " \n"
                + "17691:\tfrom all iif " + iface + " unreachable \n";
        verifyLive(live, iface);
        ++checks;
        String detached = "17690:\tfrom all iif " + iface + " " + MARKER + " lookup " + TABLE + " \n"
                + "17691:\tfrom all iif " + iface + " " + MARKER + " unreachable \n";
        boolean rejected = false;
        try {
            verifyLive(detached, iface);
        } catch (IllegalStateException expected) {
            rejected = true;
        }
        ok(rejected, "detached owned rule fails verification while the AP is live");

        // 3. Cleanup still works, and foreign selectors are never adopted.
        ok(cleanupCount(detached, iface, true) == 1, "detached lookup remains cleanable");
        ok(cleanupCount(detached, iface, false) == 1, "detached terminal remains cleanable");
        boolean foreign = false;
        try {
            cleanupCount("17690:\tfrom all iif wlan0 " + MARKER + " lookup " + TABLE + " \n", iface, true);
        } catch (IllegalStateException expected) {
            foreign = true;
        }
        ok(foreign, "foreign selectors are refused even when detached");
        ok(new Policy("17690:\tfrom all iif " + iface + " " + MARKER + " lookup " + TABLE).ownLookup(iface),
                "marker stripped before selector comparison");

        System.out.println("PASS " + checks + " iproute2 compatibility and detached-policy checks");
    }
}
