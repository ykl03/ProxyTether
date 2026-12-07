package com.proxyTether.session;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.os.Looper;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Synchronous, single-worker, fail-closed IPv4-only forwarding transaction.
 *
 * <p>Only an isolated LocalOnlyHotspot is admitted: no global tether, no wanted
 * upstream and no current upstream. The caller obtains/releases that reservation;
 * this class does not own it. Arm while it is live, then configure; a restart is
 * optional and must retain the AP name and VPN handle. No hotspot, service,
 * sysctl or offload setting is changed here. All mutations are checked and read back. A
 * failed/uncertain operation leaves guards in place; only retireWhileApDown can
 * remove them. A new instance NEVER adopts or clears a previous instance's rules.
 *
 * <p>This is deliberately a strict subset: only a complete, recognized live
 * dumpsys offload report, an on-link IPv4 VPN default, and provably non-bypassing
 * policy order are supported. Enabled BPF is admitted only with the independent
 * LocalOnly/no-global-upstream proof AND empty effective forwarding maps. Live
 * hardware offload, missing map dumps, unsupported OEM formats and conflicting
 * earlier policy rules refuse.
 * No assertion about continuous protection against another privileged rule writer
 * is possible: readbacks are observations, not an atomic lock with netd/OEM code.
 * Caller must monitor healthy(), close on drift, and stop the AP on any uncertainty.
 * IPv6 addresses/caches are not removed. App/process death leaves closed guards
 * only if closeGate completed; a separate supervisor is needed for crash safety.
 */
public final class RuntimeForwarding {
    private static final String GATE = "PXT4_G4";
    private static final String ALLOW = "PXT4_A4";
    private static final String INPUT = "PXT4_I4";
    private static final int TABLE = 18399;
    private static final int LOOKUP = 17690;
    private static final int TERMINAL = 17691;
    private static final String V4 = "iptables -w 2";
    private static final String V6 = "ip6tables -w 2";

    public static final class Snapshot {
        public final String iface, gateway, subnet, vpnIface, dns;
        public final int apIndex, vpnIndex;
        public final long vpnHandle;
        public final boolean localOnly;

        private Snapshot(String iface, String gateway, String subnet, String vpnIface,
                         String dns, int apIndex, int vpnIndex, long vpnHandle, boolean localOnly) {
            this.iface = iface;
            this.gateway = gateway;
            this.subnet = subnet;
            this.vpnIface = vpnIface;
            this.dns = dns;
            this.apIndex = apIndex;
            this.vpnIndex = vpnIndex;
            this.vpnHandle = vpnHandle;
            this.localOnly = localOnly;
        }
    }

    /* Small injectable command boundary for host tests; never executes a shell in a test. */
    interface Root { Reply exec(String command); }
    static final class Reply {
        final int code;
        final String out;
        Reply(int code, String out) {
            this.code = code;
            this.out = out == null ? "" : out;
        }
    }

    private final ConnectivityManager connectivity;
    private final Root root;
    private final String owner = UUID.randomUUID().toString().replace("-", "").substring(0, 12);
    private final String tag = "pxt4:" + owner;
    private final List<Rule> journal = new ArrayList<Rule>();
    private final List<String> chains = new ArrayList<String>();
    private Ipv4OnlyGuard ipv6;
    private Ipv6Downstream ipv6Down;
    /** Value observed on the downstream interface before this transaction wrote it, or -1. */
    private int ipv6Orig = -1;
    private boolean ipv6Attempted;
    private Snapshot initial, current;
    private boolean attempted, armed, staged, open, abandoned, retired;
    private boolean terminalAttempted, lookupAttempted, routeAttempted;
    private Thread worker;

    public RuntimeForwarding(Context context) {
        this((ConnectivityManager) context.getApplicationContext()
                .getSystemService(Context.CONNECTIVITY_SERVICE), new Root() {
            @Override public Reply exec(String command) {
                SafeRoot.Result result = SafeRoot.exec(command);
                return new Reply(result.code, result.out);
            }
        });
    }

    RuntimeForwarding(ConnectivityManager connectivity, Root root) {
        if (root == null) throw new IllegalArgumentException("Root executor missing");
        this.connectivity = connectivity;
        this.root = root;
    }

    /** Last adopted immutable identity, not a health assertion; null before arm/after retirement. */
    public synchronized Snapshot snapshot() { return current; }

    /** Exactly one app-visible TRANSPORT_VPN; no package/tunnel-name heuristics. */
    public synchronized Snapshot capture() {
        onWorker();
        if (connectivity == null) throw failure("ConnectivityManager unavailable");
        String dump = run("dumpsys tethering");
        KernelSnapshot.Hotspot ap = KernelSnapshot.hotspot(dump, run("ip -4 -o addr show"));
        if (ap == null) throw failure("No unambiguous live tethered hotspot");
        name(ap.iface);
        validateAp(ap.gateway, ap.subnet, ap.cidr);
        Network selected = null;
        for (Network network : connectivity.getAllNetworks()) {
            NetworkCapabilities caps = connectivity.getNetworkCapabilities(network);
            if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                if (selected != null) throw failure("More than one user-visible VPN");
                selected = network;
            }
        }
        if (selected == null) throw failure("No user-visible VPN");
        LinkProperties lp = connectivity.getLinkProperties(selected);
        if (lp == null) throw failure("VPN LinkProperties unavailable");
        String vpn = lp.getInterfaceName();
        name(vpn);
        if (vpn.equals(ap.iface)) throw failure("VPN and downstream interface are identical");
        boolean address = false, defaultRoute = false;
        for (LinkAddress link : lp.getLinkAddresses()) {
            if (usable(link.getAddress())) address = true;
        }
        for (RouteInfo route : lp.getRoutes()) {
            if (route.isDefaultRoute() && route.getDestination().getAddress() instanceof Inet4Address
                    && route.getType() == RouteInfo.RTN_UNICAST && vpn.equals(route.getInterface())) {
                // The private default below is on-link. Never silently discard a required gateway.
                if (route.hasGateway()) throw failure("Gatewayed VPN default unsupported");
                defaultRoute = true;
            }
        }
        if (!address || !defaultRoute) throw failure("VPN lacks a usable on-link IPv4 default");
        String dns = null;
        for (InetAddress candidate : lp.getDnsServers()) {
            if (usable(candidate) && !inSubnet(candidate.getHostAddress(), ap.subnet)) {
                dns = candidate.getHostAddress();
                break;
            }
        }
        if (dns == null) throw failure("VPN lacks an IPv4 resolver outside downstream subnet");
        int apIndex = ifindex(ap.iface), vpnIndex = ifindex(vpn);
        if (apIndex == vpnIndex) throw failure("AP/VPN kernel identity collision");
        Snapshot snapshot = new Snapshot(ap.iface, ap.gateway, ap.subnet, vpn, dns,
                apIndex, vpnIndex, selected.getNetworkHandle(), ap.localOnly);
        if (snapshot.vpnHandle == 0) throw failure("VPN network handle unavailable");
        // Reject an AP transition during the multi-command capture.
        String again = KernelSnapshot.liveHotspotIface(run("dumpsys tethering"));
        if (!snapshot.iface.equals(again) || ifindex(snapshot.iface) != apIndex
                || ifindex(vpn) != vpnIndex) throw failure("Interfaces changed during capture");
        return snapshot;
    }

    /** Installs closed IPv4 gates, INPUT/DHCP isolation, IPv6 suppression and terminal policy. */
    public synchronized void arm(Snapshot snapshot) {
        onWorker();
        if (attempted || retired || abandoned) throw failure("Fresh runtime instance required");
        if (snapshot == null) throw new IllegalArgumentException("Snapshot missing");
        requireSame(snapshot, capture(), true);
        if (!snapshot.localOnly) throw failure("Only isolated LocalOnlyHotspot may be armed");
        requireFresh();
        attempted = true;
        initial = current = snapshot;
        ipv6 = new Ipv4OnlyGuard(snapshot.iface, snapshot.apIndex, owner);
        ipv6Down = new Ipv6Downstream(snapshot.iface, owner);
        try {
            // Disable downstream IPv6 first: assertNoOffload() requires it, and it must hold
            // before any rule is installed so no client can be addressed over IPv6 meanwhile.
            reassertIpv6Down();
            assertNoOffload(root);
            createChain(GATE);
            add(rule(V4, null, GATE, closed()), false);
            // Both directions are above ALL platform forwarding accepts.
            add(rule(V4, null, "FORWARD", "-i " + snapshot.iface + comment() + " -j " + GATE), true);
            add(rule(V4, null, "FORWARD", "-o " + snapshot.iface + comment() + " -j " + GATE), true);
            createChain(INPUT);
            add(rule(V4, null, INPUT,
                    "-p udp -m udp --sport 68 --dport 67" + comment() + " -j ACCEPT"), false);
            add(rule(V4, null, INPUT, closed()), false);
            add(rule(V4, null, "INPUT", "-i " + snapshot.iface + comment() + " -j " + INPUT), true);
            for (Ipv4OnlyGuard.Rule guard : ipv6.rules()) {
                Rule rule = fromGuard(guard);
                add(rule, true);
            }
            terminalAttempted = true; // Record before execution: timeout may occur after mutation.
            run(terminalCommand("add"));
            verifyPolicy(false);
            verifyGuards(false);
            requireSame(snapshot, capture(), true);
            assertNoOffload(root);
            armed = true;
        } catch (RuntimeException error) {
            closeAfterFailure(error);
            throw error;
        }
    }

    /**
     * Recaptures the same AP name and VPN handle after caller-observed stop/restart.
     * New AP IPv4 configuration/ifindex are permitted; staged rules use only the new snapshot.
     * This method is single-use. On failure do not restart again: stop and retire instead.
     */
    public synchronized void configureAfterRestart() {
        onWorker();
        if (!armed || staged || abandoned || retired) throw failure("Not a fresh armed transaction");
        try {
            verifyGuards(false);
            Snapshot now = capture();
            if (!initial.iface.equals(now.iface) || initial.vpnHandle != now.vpnHandle) {
                throw failure("Restart changed AP name or VPN network identity");
            }
            // The hotspot restart reconfigured the downstream interface, so the IPv6 disable
            // from arm() may have been reset by the platform. Re-assert it on the new interface
            // before any proof that depends on it.
            ipv6Down = new Ipv6Downstream(now.iface, owner);
            reassertIpv6Down();
            assertNoOffload(root);
            current = now;
            staged = true;
            if (!privateRoutes().isEmpty()) {
                throw failure("Private table no longer empty");
            }
            createChain(ALLOW);
            add(rule(V4, null, ALLOW, "-s " + now.subnet + " -i " + now.iface
                    + " -o " + now.vpnIface + comment() + " -j ACCEPT"), false);
            add(rule(V4, null, ALLOW, "-d " + now.subnet + " -i " + now.vpnIface
                    + " -o " + now.iface + " -m conntrack --ctstate RELATED,ESTABLISHED"
                    + comment() + " -j ACCEPT"), false);
            add(rule(V4, null, ALLOW, closed()), false);
            routeAttempted = true;
            run(routeCommand("add"));
            verifyRoute();
            lookupAttempted = true;
            run(lookupCommand("add"));
            verifyPolicy(true);
            add(rule(V4, "nat", "POSTROUTING", "-s " + now.subnet + " -o "
                    + now.vpnIface + comment() + " -j MASQUERADE"), true);
            for (String protocol : new String[]{"udp", "tcp"}) {
                add(rule(V4, "nat", "PREROUTING", "-s " + now.subnet + " -d "
                        + now.gateway + "/32 -i " + now.iface + " -p " + protocol
                        + " -m " + protocol + " --dport 53" + comment()
                        + " -j DNAT --to-destination " + now.dns), true);
            }
            verifyReady(false);
            // Gate replacement is the ONLY activation command. It follows every mandatory proof.
            run(V4 + " -R " + GATE + " 1 " + opened());
            open = true; // healthy readback below also handles a command succeeding late.
            verifyReady(true);
        } catch (RuntimeException error) {
            closeAfterFailure(error);
            throw error;
        }
    }

    /** Close first, independent of current AP/VPN availability. Throws if closure cannot be proved. */
    public synchronized void closeGate() {
        onWorker();
        closeGateInternal(true);
    }

    private void closeGateInternal(boolean verifyHooks) {
        open = false;
        if (!attempted || retired) return;
        if (!chains.contains(GATE)) throw failure("Gate ownership/creation was not verified; stop AP");
        List<String> actual = chainRules(V4, null, GATE);
        String closedLine = canonical("-A " + GATE + " " + closed());
        String openLine = canonical("-A " + GATE + " " + opened());
        if (actual.size() == 1 && actual.get(0).equals(closedLine)) {
            check(rule(V4, null, GATE, closed()));
        } else if (actual.size() == 1 && actual.get(0).equals(openLine)) {
            run(V4 + " -R " + GATE + " 1 " + closed());
            exactChain(V4, null, GATE, Collections.singletonList(closed()));
        } else {
            // Do not replace an unknown first rule. Prepend a tagged DROP without deleting it.
            if (actual.isEmpty() || !actual.get(0).equals(closedLine)) {
                Rule emergency = rule(V4, null, GATE, closed());
                journal.add(emergency);
                run(emergency.command("-I", true));
            }
            List<String> after = chainRules(V4, null, GATE);
            if (after.isEmpty() || !after.get(0).equals(closedLine)) {
                throw failure("Emergency gate DROP could not be verified; stop AP immediately");
            }
            check(rule(V4, null, GATE, closed()));
            // Keep this transaction unusable; cleanup must still prove every artifact's ownership.
            abandoned = true;
        }
        if (verifyHooks) verifyHookHeads();
    }

    /** Live state, not a cached stop ACK. Parse errors/unknown formats throw, never mean stopped. */
    public synchronized boolean stopped() {
        onWorker();
        return KernelSnapshot.liveHotspotIface(run("dumpsys tethering")) == null;
    }

    /**
     * Exact reverse cleanup only after a live dump proves there is no active tether of any kind.
     * False means some guard/artifact remains or verification failed. Never flushes a shared chain
     * or table and never deletes a policy by priority alone. Retry this same instance after failure.
     */
    public synchronized boolean retireWhileApDown() {
        onWorker();
        if (retired) return stopped();
        try {
            if (!stopped()) throw failure("Refusing cleanup while any tether is active");
            if (!attempted) {
                requireFresh();
                return true;
            }
            // Partial arming / a cleanup retry may legitimately have missing hooks or no chain.
            // AP absence, not a missing hook, is the cleanup authorization; unknown leftovers
            // still prevent success at requireFresh().
            if (chains.contains(GATE) && hasChain(run(V4 + " -S"), GATE)) closeGateInternal(false);
            if (lookupAttempted) removePolicy(true);
            if (routeAttempted) removeRoute();
            // Reverse journal contains exact comments and selectors only. Never normalize old rules.
            for (int index = journal.size() - 1; index >= 0; index--) {
                if (!stopped()) throw failure("Tether appeared during cleanup");
                Rule rule = journal.get(index);
                if (rule.table == null && chains.contains(rule.chain)
                        && !hasChain(run(rule.tool + " -S"), rule.chain)) {
                    journal.remove(index); // Missing private chain proves its exact rules absent.
                    continue;
                }
                List<String> actual = chainRules(rule.tool, rule.table, rule.chain);
                String line = canonical("-A " + rule.chain + " " + rule.body);
                int count = Collections.frequency(actual, line);
                if (count > 1) throw failure("Duplicate owned rule; refusing ambiguous cleanup");
                if (count == 1) {
                    check(rule);
                    run(rule.command("-D", false));
                }
                if (chainRules(rule.tool, rule.table, rule.chain).contains(line)) {
                    throw failure("Rule removal not verified");
                }
                journal.remove(index);
            }
            // GATE's first rule can have been changed to OPEN, but closure above restores DROP.
            for (int index = chains.size() - 1; index >= 0; index--) {
                if (!stopped()) throw failure("Tether appeared during chain cleanup");
                String chain = chains.get(index);
                if (!hasChain(run(V4 + " -S"), chain)) {
                    chains.remove(index); // An uncertain prior -X can have succeeded.
                    continue;
                }
                if (!chainRules(V4, null, chain).isEmpty()) {
                    throw failure("Unjournaled content in owned chain; leaving it untouched: " + chain);
                }
                run(V4 + " -X " + chain);
                if (hasChain(run(V4 + " -S"), chain)) throw failure("Chain deletion not verified");
                chains.remove(index);
            }
            // Terminal is removed LAST, after every guard and path is gone and AP is still down.
            if (!stopped()) throw failure("Tether appeared before terminal cleanup");
            if (terminalAttempted) removePolicy(false);
            restoreIpv6();
            requireFresh();
            current = null;
            armed = staged = open = false;
            retired = true;
            return true;
        } catch (RuntimeException error) {
            // No optimistic 'clean' state. Remaining exact artifacts are retained for retry.
            open = false;
            return false;
        }
    }

    /** A full live identity, rule, order, route and offload readback, not merely an internal flag. */
    public synchronized boolean healthy() {
        onWorker();
        if (!open || !staged || abandoned || retired) return false;
        try {
            verifyReady(true);
            return true;
        } catch (RuntimeException error) {
            closeAfterFailure(error);
            return false;
        }
    }

    /** Never reports cleanup. Leaves the guards closed; caller must stop the AP if this throws. */
    public synchronized void abandon() {
        onWorker();
        abandoned = true;
        closeGate();
    }

    private void verifyReady(boolean expectOpen) {
        requireSame(current, capture(), true);
        assertNoOffload(root);
        verifyGuards(expectOpen);
        exactChain(V4, null, ALLOW, Arrays.asList(
                "-s " + current.subnet + " -i " + current.iface + " -o " + current.vpnIface
                        + comment() + " -j ACCEPT",
                "-d " + current.subnet + " -i " + current.vpnIface + " -o " + current.iface
                        + " -m conntrack --ctstate RELATED,ESTABLISHED" + comment() + " -j ACCEPT",
                closed()));
        for (Rule rule : journal) {
            if (rule.table != null) check(rule);
        }
        List<String> pre = chainRules(V4, "nat", "PREROUTING");
        List<String> post = chainRules(V4, "nat", "POSTROUTING");
        List<String> ownPre = new ArrayList<String>();
        for (Rule rule : journal) {
            if ("nat".equals(rule.table) && "PREROUTING".equals(rule.chain)) {
                ownPre.add(0, canonical("-A PREROUTING " + rule.body));
            }
        }
        requirePrefix(pre, ownPre, "DNS DNAT no longer first");
        for (Rule rule : journal) {
            if ("nat".equals(rule.table) && "POSTROUTING".equals(rule.chain)) {
                requirePrefix(post, Collections.singletonList(canonical("-A POSTROUTING " + rule.body)),
                        "Tunnel-only masquerade no longer first");
            }
        }
        verifyRoute();
        verifyPolicy(true);
        // A second capture catches changes while the (potentially slow) readbacks ran.
        requireSame(current, capture(), true);
    }

    private void verifyGuards(boolean expectOpen) {
        exactChain(V4, null, GATE, Collections.singletonList(expectOpen ? opened() : closed()));
        exactChain(V4, null, INPUT, Arrays.asList(
                "-p udp -m udp --sport 68 --dport 67" + comment() + " -j ACCEPT", closed()));
        for (Ipv4OnlyGuard.Rule guard : ipv6.rules()) check(fromGuard(guard));
        // The address-level suppression must still hold on every health/verify pass: the
        // platform can reconfigure the bridge without touching our firewall rules.
        if (ipv6Down != null) {
            ipv6Down.requireDisabled(run(ipv6Down.readCommand()), run("ip -6 -o addr show"));
        }
        verifyHookHeads();
    }

    private void verifyHookHeads() {
        if (current == null) throw failure("No owned AP identity");
        requirePrefix(chainRules(V4, null, "FORWARD"), Arrays.asList(
                canonical("-A FORWARD -o " + current.iface + comment() + " -j " + GATE),
                canonical("-A FORWARD -i " + current.iface + comment() + " -j " + GATE)),
                "IPv4 gate hooks are not first; stop AP");
        requirePrefix(chainRules(V4, null, "INPUT"), Collections.singletonList(
                canonical("-A INPUT -i " + current.iface + comment() + " -j " + INPUT)),
                "IPv4 INPUT isolation is not first");
        if (ipv6 != null) {
            for (String chain : new String[]{"INPUT", "OUTPUT", "FORWARD"}) {
                List<String> expected = new ArrayList<String>();
                for (Ipv4OnlyGuard.Rule guard : ipv6.rules()) {
                    Rule rule = fromGuard(guard);
                    if (chain.equals(rule.chain)) expected.add(0, canonical("-A " + chain + " " + rule.body));
                }
                requirePrefix(chainRules(V6, null, chain), expected, "IPv6 guard order changed");
            }
        }
    }

    /**
     * Tables this transaction may write into. IPv6 is only ever DROPped in {@code filter}:
     * this kernel builds without {@code ip6_tables} nat (verified on PD2520: {@code
     * ip6tables -t nat} reports "Table does not exist"), so scanning it would abort every arm
     * and every retirement before a single rule was touched.
     */
    private static final String[][] OWNED_TABLES = {
            {V4, "filter"}, {V4, "nat"}, {V6, "filter"}
    };

    private void requireFresh() {
        for (String[] entry : OWNED_TABLES) {
            String dump = run(entry[0] + " -t " + entry[1] + " -S");
            if (dump.contains("PXT4_") || dump.contains("pxt4:")) {
                throw failure("App namespace collision; previous rules are not adopted or cleared");
            }
        }
        // Fail early with an actionable message if a table we depend on is unavailable,
        // rather than at the first -N/-I with a raw iproute2 error.
        for (String[] entry : OWNED_TABLES) {
            if (!tableExists(entry[0], entry[1])) {
                throw failure("内核缺少 " + entry[0] + " 的 " + entry[1] + " 表，无法安全建立拦截规则");
            }
        }
        for (String line : lines(run("ip -4 rule show"))) {
            Policy rule = policy(line);
            if (rule.priority == LOOKUP || rule.priority == TERMINAL
                    || rule.tail.matches(".*\\b(?:lookup|table) " + TABLE + "(?: .*|$)")) {
                throw failure("Reserved policy collision");
            }
        }
        if (!privateRoutes().isEmpty()) {
            throw failure("Reserved table is not empty");
        }
    }

    /** True only when the kernel actually provides this table; a missing table is not fatal readback. */
    private boolean tableExists(String tool, String table) {
        Reply reply = root.exec(tool + " -t " + table + " -S");
        // "Table does not exist" is a normal answer, not an error; any success is proof.
        return reply != null && reply.code == 0;
    }

    private void createChain(String chain) {
        if (hasChain(run(V4 + " -S"), chain)) throw failure("Chain collision: " + chain);
        run(V4 + " -N " + chain);
        chains.add(chain); // Successful creation only. A timed-out -N is intentionally not adopted.
        if (!hasChain(run(V4 + " -S"), chain)) throw failure("Chain creation not verified");
        if (!chainRules(V4, null, chain).isEmpty()) throw failure("New chain not empty");
    }

    private void add(Rule rule, boolean head) {
        String line = canonical("-A " + rule.chain + " " + rule.body);
        if (chainRules(rule.tool, rule.table, rule.chain).contains(line)) throw failure("Exact rule collision");
        journal.add(rule); // Before command, including timeout/unknown outcome.
        run(rule.command(head ? "-I" : "-A", head));
        check(rule);
        List<String> after = chainRules(rule.tool, rule.table, rule.chain);
        if (Collections.frequency(after, line) != 1 || (head && !after.get(0).equals(line))) {
            throw failure("Rule existence/order readback failed");
        }
    }

    private void exactChain(String tool, String table, String chain, List<String> bodies) {
        List<String> expected = new ArrayList<String>();
        for (String body : bodies) {
            expected.add(canonical("-A " + chain + " " + body));
            check(rule(tool, table, chain, body));
        }
        if (!chainRules(tool, table, chain).equals(expected)) throw failure("Unexpected chain contents/order: " + chain);
    }

    private List<String> chainRules(String tool, String table, String chain) {
        List<String> result = new ArrayList<String>();
        for (String line : lines(run(tool + (table == null ? "" : " -t " + table) + " -S " + chain))) {
            String normalized = canonical(line);
            if (normalized.startsWith("-A " + chain + " ")) result.add(normalized);
            else if (!normalized.equals("-N " + chain) && !normalized.startsWith("-P " + chain + " ")) {
                throw failure("Unknown firewall readback: " + line);
            }
        }
        return result;
    }

    private void check(Rule rule) { run(rule.command("-C", false)); }

    /** All-table numeric dump succeeds even when the private FIB table does not yet exist. */
    private List<String> privateRoutes() {
        List<String> result = new ArrayList<String>();
        for (String line : lines(run("ip -4 route show table all"))) {
            List<String> tokens = new ArrayList<String>(Arrays.asList(canonical(line).split(" ")));
            int table = tokens.indexOf("table");
            if (table < 0) continue; // iproute2 omits the main table identifier.
            if (table + 1 >= tokens.size() || !tokens.get(table + 1).matches("[0-9]+")) {
                throw failure("Numeric route table readback unsupported");
            }
            if (!tokens.get(table + 1).equals(Integer.toString(TABLE))) continue;
            tokens.remove(table + 1);
            tokens.remove(table);
            StringBuilder route = new StringBuilder();
            for (String token : tokens) {
                if (route.length() > 0) route.append(' ');
                route.append(token);
            }
            result.add(route.toString());
        }
        return result;
    }

    private void verifyRoute() {
        List<String> routes = privateRoutes();
        String expected = "default dev " + current.vpnIface + " proto 4 scope 253";
        if (routes.size() != 1 || !canonical(routes.get(0)).equals(expected)) {
            throw failure("Private table is not the exclusive exact tunnel default");
        }
        if (ifindex(current.vpnIface) != current.vpnIndex) throw failure("VPN ifindex changed");
    }

    private static final String DETACHED_MARKER = "[detached]";

    private void verifyPolicy(boolean lookupExpected) {
        int lookups = 0, terminals = 0;
        int previous = -1;
        for (String line : lines(run("ip -4 rule show"))) {
            Policy rule = policy(line);
            if (rule.priority < previous) throw failure("Policy dump is not ordered");
            previous = rule.priority;
            if (rule.priority == LOOKUP) {
                // A detached marker here means the owned interface vanished while the AP was
                // supposed to be live: treat as drift rather than silently accepting the rule.
                if (rule.detached || !rule.tail.equals("from all iif " + current.iface + " lookup " + TABLE)) {
                    throw failure("Lookup priority has foreign selectors");
                }
                lookups++;
            } else if (rule.priority == TERMINAL) {
                if (rule.detached || !terminalTail(rule.tail)) throw failure("Terminal priority has foreign selectors");
                terminals++;
            } else if (rule.tail.matches(".*\\b(?:lookup|table) " + TABLE + "(?: .*|$)")) {
                throw failure("Foreign reference to private routing table");
            } else if (!rule.detached && rule.priority < TERMINAL && !earlierRuleCannotBypass(rule)) {
                throw failure("Earlier routing rule could bypass private policy: " + line);
            }
        }
        if (terminals != 1 || lookups != (lookupExpected ? 1 : 0)) {
            throw failure("Exact policy existence/count readback failed");
        }
    }

    private boolean earlierRuleCannotBypass(Policy rule) {
        if (rule.priority == 0 && (rule.tail.equals("from all lookup 255")
                || rule.tail.equals("from all lookup local"))) return true;
        // Do not infer that fwmarks/UID selectors cannot match forwarded traffic.
        // Only a positive, different incoming interface is sufficient proof here.
        if (rule.tail.startsWith("not ") || rule.tail.contains(" not ")) return false;
        Matcher match = Pattern.compile("(?:^| )iif ([A-Za-z0-9_.-]+)(?: |$)").matcher(rule.tail);
        return match.find() && !match.group(1).equals(current.iface);
    }

    private void removePolicy(boolean lookup) {
        List<String> actual = lines(run("ip -4 rule show"));
        int count = 0;
        for (String line : actual) {
            Policy rule = policy(line);
            if (rule.priority == (lookup ? LOOKUP : TERMINAL)) {
                // Cleanup runs only after the caller proved no tether is active, so an
                // interface that disappeared (and therefore printed the detached marker)
                // is still unambiguously this transaction's own rule. The selectors must
                // otherwise match exactly; a foreign selector is never deleted.
                boolean exact = lookup ? isOwnLookup(rule.tail) : isOwnTerminal(rule.tail);
                if (!exact) throw failure("Policy ownership changed; not deleting foreign selectors");
                count++;
            }
        }
        if (count > 1) throw failure("Duplicate policy; refusing ambiguous deletion");
        if (count == 1) run(lookup ? lookupCommand("del") : terminalCommand("del"));
        for (String line : lines(run("ip -4 rule show"))) {
            if (policy(line).priority == (lookup ? LOOKUP : TERMINAL)) throw failure("Policy removal not verified");
        }
        if (lookup) lookupAttempted = false; else terminalAttempted = false;
    }

    private void removeRoute() {
        List<String> routes = privateRoutes();
        if (!routes.isEmpty()) {
            verifyRoute();
            run(routeCommand("del"));
        }
        if (!privateRoutes().isEmpty()) throw failure("Route removal not verified");
        routeAttempted = false;
    }

    /**
     * Idempotent re-assertion of the downstream IPv6 disable, keeping the first recorded
     * original value so retirement restores what the user actually had.
     */
    private void reassertIpv6Down() {
        int now = Ipv6Downstream.parseFlag(run(ipv6Down.readCommand()));
        if (now == 1) {
            // Already disabled. Do not overwrite ipv6Orig: the true original was recorded at arm.
            ipv6Down.requireDisabled(run(ipv6Down.readCommand()), run("ip -6 -o addr show"));
            return;
        }
        if (ipv6Orig < 0) ipv6Orig = now;
        ipv6Attempted = true;
        run(ipv6Down.disableCommand());
        ipv6Down.requireDisabled(run(ipv6Down.readCommand()), run("ip -6 -o addr show"));
    }

    /**
     * Best-effort restore of the downstream IPv6 flag this transaction wrote.
     *
     * <p>Measured on PD2520: writing {@code disable_ipv6=0} back does NOT re-add the global
     * prefix that {@code disable_ipv6=1} removed. Only restarting the hotspot reconfigures
     * the bridge. And a restarted {@code ap_br_*} interface begins at the platform default,
     * so a stale recorded 1 must not be written over a freshly configured interface. Failure
     * to restore is not treated as an unclean artifact: it holds no traffic and grants no
     * access, and reporting it would block every retirement after a restart.
     */
    private void restoreIpv6() {
        if (!ipv6Attempted || ipv6Down == null || ipv6Orig < 0) return;
        ipv6Attempted = false;
        try {
            int now = Ipv6Downstream.parseFlag(run(ipv6Down.readCommand()));
            if (now == ipv6Orig) return;
            run(ipv6Down.restoreCommand(ipv6Orig));
            int after = Ipv6Downstream.parseFlag(run(ipv6Down.readCommand()));
            if (after != ipv6Orig) throw failure("IPv6 flag restore not verified");
        } catch (RuntimeException error) {
            // A vanished interface proves the value is no longer ours to restore.
            if (error.getMessage() != null && error.getMessage().contains("No such file")) return;
            throw error;
        }
    }

    private String routeCommand(String operation) {
        return "ip -4 route " + operation + " table " + TABLE + " default dev "
                + current.vpnIface + " proto static scope link";
    }
    private String lookupCommand(String operation) {
        return "ip -4 rule " + operation + " priority " + LOOKUP + " iif " + current.iface + " lookup " + TABLE;
    }
    private String terminalCommand(String operation) {
        return "ip -4 rule " + operation + " priority " + TERMINAL + " iif " + current.iface + " unreachable";
    }
    private boolean isOwnLookup(String strippedTail) {
        return strippedTail.equals("from all iif " + current.iface + " lookup " + TABLE);
    }

    private boolean isOwnTerminal(String strippedTail) {
        return terminalTail(strippedTail);
    }

    private boolean terminalTail(String tail) {
        // iproute2 versions print the action either before or after iif; no extra selectors allowed.
        return tail.equals("from all iif " + current.iface + " unreachable")
                || tail.equals("from all iif " + current.iface + " unreachable proto unspec")
                || tail.equals("from all iif " + current.iface + " lookup unspec unreachable");
    }

    /**
     * Strict live isolation report for the LocalOnly hotspot.
     *
     * <p>Requires, together: (1) hardware offload not engaged, (2) every BPF forwarding map
     * empty, (3) the downstream interface holding no global IPv6 prefix. Measured on PD2520,
     * all three are observable in LocalOnly mode; the third is what closes the IPv6 question
     * without a HIDL readback.
     */
    static void assertNoOffload(Root executor) {
        String dump = checked(executor, "dumpsys tethering");
        KernelSnapshot.Hotspot ap = KernelSnapshot.hotspot(dump,
                checked(executor, "ip -4 -o addr show"));
        if (ap == null || !ap.localOnly) throw failure("Global tethering is not isolated from offload");
        List<String> all = Arrays.asList(dump.replace("\r", "").split("\n"));
        boolean halClosed = false, bpfReported = false;
        int wanted = 0, upstream = 0, forwarding = -1;
        for (int index = 0; index < all.size(); index++) {
            String text = all.get(index).trim();
            // Anchored, untimestamped state lines only: SharedLog history must not count as proof.
            if (text.equals("Offload HALs started") || text.matches("(?i).*hardware.*offload.*(?:running|started):? true.*")) {
                throw failure("Active hardware tether offload bypasses firewall gates");
            }
            if (text.equals("Offload HALs not started")) halClosed = true;
            // PD2520 (OriginOS 7) never prints the HAL line at all: TetheringConfiguration.dump()
            // returns early on the disabled path, so the only hardware-offload state obtainable
            // is the configuration line "Offload disabled". Requiring the HAL line there would be
            // unsatisfiable rather than safe. The config bit alone is NOT treated as sufficient:
            // the two independent proofs below must also hold.
            if (text.equals("Offload disabled")) halClosed = true;
            if (text.equals("mIsBpfEnabled: false") || text.equals("mIsBpfEnabled: true")) bpfReported = true;
            if (text.equals("Upstream wanted: false")) wanted++;
            if (text.equals("Upstream wanted: true")) throw failure("Global tether upstream is wanted");
            if (text.equals("Current upstream interface(s): null")) upstream++;
            if (text.startsWith("Current upstream interface(s): ")
                    && !text.equals("Current upstream interface(s): null")) throw failure("Global upstream is assigned");
            if (text.equals("Forwarding rules:")) {
                if (forwarding >= 0) throw failure("Ambiguous BPF forwarding report");
                forwarding = index;
            }
        }
        if (wanted != 1 || upstream != 1) throw failure("LocalOnly no-upstream live proof is missing/ambiguous");
        if (forwarding < 0) throw failure("Missing live BPF forwarding rules report");
        int base = indentation(all.get(forwarding));
        boolean downstreamMemory = false;
        boolean[] maps = new boolean[4];
        int section = -1;
        boolean sectionEmpty = false;
        for (int index = forwarding + 1; index < all.size(); index++) {
            String raw = all.get(index), text = raw.trim();
            if (text.isEmpty()) continue;
            if (indentation(raw) <= base) break;
            int next = mapHeading(text);
            if (text.equals("IPv6 Forwarding rules by downstream interface:") || next >= 0) {
                if (section >= 0 && !sectionEmpty) throw failure("Incomplete BPF forwarding map dump");
                if (section == -2 && !downstreamMemory) throw failure("Incomplete in-memory IPv6 forwarding dump");
                section = next >= 0 ? next : -2;
                sectionEmpty = false;
                continue;
            }
            if (section == -2 && text.equals("No downstream IPv6 rules")) {
                downstreamMemory = true;
                sectionEmpty = true;
            } else if (section >= 0 && emptyMapLine(section, text)) {
                if (maps[section]) throw failure("Duplicate BPF map dump");
                maps[section] = sectionEmpty = true;
            } else {
                throw failure("Nonempty or unreadable BPF forwarding rules: " + text);
            }
        }
        if (!downstreamMemory || !maps[0] || !maps[1] || !maps[2] || !maps[3]) {
            throw failure("Cannot prove all IPv4/IPv6 BPF forwarding maps empty");
        }
        if (!bpfReported) throw failure("BPF feature state is not reported");
        if (!halClosed) {
            // Neither "Offload HALs not started" nor "Offload disabled" was present. Whatever
            // the reason, the hardware path is unaccounted for and must not be assumed absent.
            throw failure("无法确认硬件热点加速已关闭；请勿在此状态下依赖 IPv6 拦截");
        }
        // Independent of the offload reports above: with no global prefix on the downstream
        // interface there is no IPv6 address to hand out. This is the proof that does not
        // depend on OEM dump wording.
        Ipv6Downstream downstream = new Ipv6Downstream(ap.iface, "000000000000");
        downstream.requireDisabled(checked(executor, downstream.readCommand()),
                checked(executor, "ip -6 -o addr show"));
    }

    private static int mapHeading(String text) {
        if (text.startsWith("IPv6 Upstream: ")) return 0;
        if (text.startsWith("IPv6 Downstream: ")) return 1;
        if (text.startsWith("IPv4 Upstream: ")) return 2;
        if (text.startsWith("IPv4 Downstream: ")) return 3;
        return -1;
    }
    private static boolean emptyMapLine(int section, String line) {
        if (section == 0) return line.equals("No IPv6 upstream rules");
        if (section == 1) return line.equals("No IPv6 downstream rules");
        return line.equals("No rules"); // Missing/null maps ('No support') are NOT proof of emptiness.
    }
    private static int indentation(String line) {
        int result = 0;
        while (result < line.length() && line.charAt(result) == ' ') result++;
        return result;
    }

    private void closeAfterFailure(RuntimeException original) {
        try { closeGate(); }
        catch (RuntimeException closeFailure) { original.addSuppressed(closeFailure); }
    }
    private void onWorker() {
        if (Looper.myLooper() == Looper.getMainLooper()) throw failure("Worker thread required");
        Thread thread = Thread.currentThread();
        if (worker == null) worker = thread;
        else if (worker != thread) throw failure("Use one serialized worker for this runtime");
    }
    private int ifindex(String iface) {
        name(iface);
        List<String> output = lines(run("ip -o link show dev " + iface));
        if (output.size() != 1) throw failure("Missing/ambiguous kernel interface: " + iface);
        Matcher matcher = Pattern.compile("^(\\d+): ([^: ]+): <([^>]+)> .* state (UP|UNKNOWN)(?: .*)?$")
                .matcher(output.get(0));
        if (!matcher.matches() || !Arrays.asList(matcher.group(3).split(",")).contains("UP")) {
            throw failure("Interface is not administratively live/UP: " + iface);
        }
        String kernelName = matcher.group(2).split("@", 2)[0];
        int index = Integer.parseInt(matcher.group(1));
        if (!kernelName.equals(iface) || index <= 0) throw failure("Invalid kernel interface identity");
        return index;
    }
    private String run(String command) { return checked(root, command); }
    private static String checked(Root root, String command) {
        Reply result = root.exec(command);
        if (result == null || result.code != 0) {
            throw failure("Mandatory root command failed: " + command + " -> "
                    + (result == null ? "no result" : result.code + ": " + result.out));
        }
        return result.out;
    }
    private String comment() { return " -m comment --comment " + tag; }
    private String closed() { return "-m comment --comment " + tag + " -j DROP"; }
    private String opened() { return "-m comment --comment " + tag + " -j " + ALLOW; }
    private static Rule rule(String tool, String table, String chain, String body) {
        return new Rule(tool, table, chain, body);
    }
    private static Rule fromGuard(Ipv4OnlyGuard.Rule guard) {
        List<String> tokens = guard.check;
        return rule(V6, null, tokens.get(4), Ipv4OnlyGuard.shell(tokens.subList(5, tokens.size())));
    }
    private static final class Rule {
        final String tool, table, chain, body;
        Rule(String tool, String table, String chain, String body) {
            this.tool = tool; this.table = table; this.chain = chain; this.body = body;
        }
        String command(String operation, boolean head) {
            return tool + (table == null ? "" : " -t " + table) + " " + operation + " "
                    + chain + (head ? " 1" : "") + " " + body;
        }
    }
    private static final class Policy {
        final int priority;
        final String tail;
        /** Set when iproute2 prints the marker for an interface that no longer exists. */
        final boolean detached;
        Policy(int priority, String tail) {
            this.priority = priority;
            this.detached = tail.contains(DETACHED_MARKER);
            this.tail = canonical(tail.replace(DETACHED_MARKER, ""));
        }
    }
    private static Policy policy(String line) {
        Matcher matcher = Pattern.compile("^(\\d+):\\s+(.+)$").matcher(line.trim());
        if (!matcher.matches()) throw failure("Unknown policy readback: " + line);
        return new Policy(Integer.parseInt(matcher.group(1)), matcher.group(2));
    }
    private static boolean hasChain(String dump, String chain) {
        for (String line : lines(dump)) if (canonical(line).equals("-N " + chain)) return true;
        return false;
    }
    private static void requirePrefix(List<String> actual, List<String> expected, String error) {
        if (actual.size() < expected.size() || !actual.subList(0, expected.size()).equals(expected)) {
            throw failure(error);
        }
    }
    private static String canonical(String text) {
        String normalized = text.trim().replace("\"", "").replace("'", "").replaceAll("\\s+", " ");
        Matcher states = Pattern.compile("--ctstate ([A-Z,]+)").matcher(normalized);
        if (states.find()) {
            String[] values = states.group(1).split(",");
            Arrays.sort(values);
            normalized = normalized.substring(0, states.start(1)) + join(values)
                    + normalized.substring(states.end(1));
        }
        return normalized;
    }
    private static String join(String[] values) {
        StringBuilder result = new StringBuilder();
        for (String value : values) { if (result.length() > 0) result.append(','); result.append(value); }
        return result.toString();
    }
    private static List<String> lines(String text) {
        List<String> result = new ArrayList<String>();
        for (String line : text.split("\n")) if (!line.trim().isEmpty()) result.add(line.trim());
        return result;
    }
    private static void name(String iface) {
        if (iface == null || !iface.matches("[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")) {
            throw failure("Unsafe/missing kernel interface name");
        }
    }
    private static boolean usable(InetAddress address) {
        return address instanceof Inet4Address && !address.isAnyLocalAddress()
                && !address.isLoopbackAddress() && !address.isLinkLocalAddress()
                && !address.isMulticastAddress() && (ipv4(address.getHostAddress()) >>> 24) < 224;
    }
    private static void validateAp(String gateway, String subnet, String cidr) {
        int ip = ipv4(gateway);
        String[] parts = subnet.split("/", -1);
        if (parts.length != 2 || !parts[1].matches("[0-9]{1,2}")) throw failure("Invalid AP subnet");
        int prefix = Integer.parseInt(parts[1]);
        if (prefix < 16 || prefix > 30) throw failure("Unsupported AP prefix");
        int mask = -1 << (32 - prefix), network = ip & mask;
        if (!human(network).equals(parts[0]) || !cidr.equals(gateway + "/" + prefix)
                || ip == network || ip == (network | ~mask)
                || ((ip & 0xff000000) != 0x0a000000 && (ip & 0xfff00000) != 0xac100000
                && (ip & 0xffff0000) != 0xc0a80000)) throw failure("AP is not a canonical private host/subnet");
    }
    private static boolean inSubnet(String address, String subnet) {
        String[] parts = subnet.split("/", -1);
        int prefix = Integer.parseInt(parts[1]);
        int mask = -1 << (32 - prefix);
        return (ipv4(address) & mask) == ipv4(parts[0]);
    }
    private static int ipv4(String text) {
        if (text == null) throw failure("Missing IPv4 literal");
        String[] parts = text.split("\\.", -1);
        if (parts.length != 4) throw failure("Invalid IPv4 literal");
        int result = 0;
        for (String part : parts) {
            if (!part.matches("0|[1-9][0-9]{0,2}")) throw failure("Noncanonical IPv4 literal");
            int octet = Integer.parseInt(part);
            if (octet > 255) throw failure("Invalid IPv4 octet");
            result = (result << 8) | octet;
        }
        return result;
    }
    private static String human(int ip) {
        return String.format(Locale.ROOT, "%d.%d.%d.%d", ip >>> 24, (ip >>> 16) & 255, (ip >>> 8) & 255, ip & 255);
    }
    private static void requireSame(Snapshot expected, Snapshot actual, boolean exactAp) {
        if (expected.localOnly != actual.localOnly || expected.vpnHandle != actual.vpnHandle
                || !expected.vpnIface.equals(actual.vpnIface)
                || expected.vpnIndex != actual.vpnIndex || !expected.dns.equals(actual.dns)
                || !expected.iface.equals(actual.iface)
                || (exactAp && (expected.apIndex != actual.apIndex || !expected.gateway.equals(actual.gateway)
                || !expected.subnet.equals(actual.subnet)))) throw failure("Live AP/VPN identity changed");
    }
    private static IllegalStateException failure(String message) { return new IllegalStateException(message); }
}
