package com.proxyTether.session;

/** Shell fragments for a disjoint IPv4 partition, while the shared forwarding gate is closed. */
final class SplitIpv4Rules {
    private SplitIpv4Rules() { }
    // Routing protocol reserved by this app within its private FIB table (not global matches).
    static final int PROTOCOL = 99;

    static String bindings(Ipv4PrefixSet scope, ProxyNetworkProfile.Physical up) {
        if (scope == null || scope.vpn.isEmpty() || (!scope.direct.isEmpty() && up == null)) {
            throw new IllegalArgumentException("Missing split routing binding");
        }
        return "SPLIT=1\nVPN_SCOPE='" + join(scope.vpn) + "'\nDIRECT_SCOPE='" + join(scope.direct) + "'\n"
                + "UP=" + (up == null ? "" : up.iface) + "\nUP_ID=" + (up == null ? "0" : up.netId)
                + "\nUP_GW=" + (up == null || up.gateway == null ? "" : up.gateway) + "\n";
    }

    private static String join(java.util.List<String> prefixes) {
        StringBuilder out = new StringBuilder();
        for (String cidr : prefixes) {
            if (out.length() > 0) out.append(' ');
            out.append(cidr);
        }
        return out.toString();
    }

    /**
     * Compare with ConnectivityService both before disrupting the hotspot and before reopening
     * the gate. The dump is piped straight into {@code sed}: storing it in a variable and passing
     * it to {@code printf} exceeds mksh's single-argument limit (the dump is several hundred KB),
     * which failed as "Argument list too long" and aborted a valid transaction.
     */
    static final String UPLINK_CHECK = "check_up() {\n"
            + "  if [ -z \"$DIRECT_SCOPE\" ]; then [ \"$UP_ID\" = 0 ] && [ -z \"$UP\" ]; return; fi\n"
            + "  [ -n \"$UP\" ] && [ \"$UP_ID\" != 0 ] || return 1\n"
            + "  [ \"$UP\" != \"${AP:-}\" ] && [ \"$UP\" != \"$VPN\" ] || return 1\n"
            + "  default_id=$(dumpsys connectivity 2>/dev/null"
            + " | sed -n 's/^Active default network: \\([0-9][0-9]*\\)$/\\1/p' | head -1)\n"
            + "  [ \"$default_id\" = \"$UP_ID\" ] && ip -o link show dev \"$UP\" >/dev/null\n"
            + "}\n";

    /** Digest straight from a pipe; never re-expands a large text block as an argument. */
    static final String DIGESTS = "digest() { LC_ALL=C sort | sha256sum | awk '{print $1}'; }\n"
            + "FIB_HASH=$(ip -4 route show table \"$TBL\" | digest) || die '无法核验分流路由'\n"
            + "ALLOW_HASH=$($V4 -S \"$ALLOW\" | sha256sum | awk '{print $1}') || die '无法核验分流放行链'\n"
            + "NAT_HASH=$($V4 -t nat -S | grep -F -- \"$TAG\" | sha256sum | awk '{print $1}') || die '无法核验分流 NAT'\n";

    /** No fallback default for the physical link: it only receives explicit complement routes. */
    static final String ROUTES = "for p in $VPN_SCOPE; do\n"
            + "  ip -4 route add table \"$TBL\" \"$p\" dev \"$VPN\" scope link proto " + PROTOCOL + " || die '无法建立 VPN 网段路由'\n"
            + "done\n"
            + "for p in $DIRECT_SCOPE; do\n"
            + "  if [ -n \"$UP_GW\" ]; then\n"
            + "    ip -4 route add table \"$TBL\" \"$p\" via \"$UP_GW\" dev \"$UP\" onlink proto " + PROTOCOL + " || die '无法建立普通上游网段路由'\n"
            + "  else\n"
            + "    ip -4 route add table \"$TBL\" \"$p\" dev \"$UP\" scope link proto " + PROTOCOL + " || die '无法建立普通上游网段路由'\n"
            + "  fi\n"
            + "done\n";

    /** Arm only: batch add routes while the forwarding gate is closed. Resume still uses ROUTES. */
    static final String ARM_ROUTES = "if [ \"$FIB_COUNT\" -gt 4 ] && printf '%s\\n' 'link show dev lo' | ip -4 -batch - >/dev/null 2>&1; then\n"
            + "  { for p in $VPN_SCOPE; do echo \"route add table $TBL $p dev $VPN scope link proto " + PROTOCOL + "\"; done\n"
            + "    for p in $DIRECT_SCOPE; do\n"
            + "      if [ -n \"$UP_GW\" ]; then echo \"route add table $TBL $p via $UP_GW dev $UP onlink proto " + PROTOCOL + "\";\n"
            + "      else echo \"route add table $TBL $p dev $UP scope link proto " + PROTOCOL + "\"; fi\n"
            + "    done; } | ip -4 -batch - || die '无法批量建立分流路由'\n"
            + "else\n" + ROUTES + "fi\n";

    /** Both directions match explicit addresses and interfaces; even a wrong kernel route cannot leak. */
    static final String FILTER = "  split_filter() {\n"
            + "    split_if=$1; shift\n"
            + "    for split_p; do\n"
            + "      fw_rule -A \"$ALLOW\" -s \"$SUBNET\" -i \"$AP\" -d \"$split_p\" -o \"$split_if\" -m comment --comment \"$TAG\" -j ACCEPT || return 1\n"
            + "      fw_rule -A \"$ALLOW\" -d \"$SUBNET\" -o \"$AP\" -s \"$split_p\" -i \"$split_if\" -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment \"$TAG\" -j ACCEPT || return 1\n"
            + "    done\n"
            + "  }\n"
            + "  split_filter \"$VPN\" $VPN_SCOPE || die '建立 VPN 放行规则失败'\n"
            + "  if [ -n \"$DIRECT_SCOPE\" ]; then split_filter \"$UP\" $DIRECT_SCOPE || die '建立直连放行规则失败'; fi\n";

    static final String DIRECT_NAT = "  if [ -n \"$DIRECT_SCOPE\" ]; then\n"
            + "    fw_rule -I POSTROUTING 1 -s \"$SUBNET\" -o \"$UP\" -m comment --comment \"$TAG\" -j MASQUERADE || die '普通上游 NAT 安装失败'\n"
            + "  fi\n";
}
