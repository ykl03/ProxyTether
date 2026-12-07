package com.proxyTether.session;

/** Five seconds from the first detected failure; never extends the original budget. */
final class ProxyReconnect {
    static final long GRACE_MS = 5_000L;
    private long deadline = -1;

    boolean waiting() { return deadline >= 0; }
    long deadline() { return deadline; }
    void begin(long now) { if (!waiting()) deadline = now + GRACE_MS; }
    boolean expired(long now) { return waiting() && now >= deadline; }
    void reset() { deadline = -1; }

    /** Only repair the existing binding. A different interface or resolver needs a fresh arm. */
    static boolean compatible(RootScript.Plan owner, String iface, String dns) {
        return owner != null && owner.vpnIface.equals(iface) && owner.dns.equals(dns);
    }

    static boolean gate(RootScript.Plan owner, int newIndex, long until) {
        if (owner == null) return false;
        try { return SafeRoot.exec(command(owner, newIndex, until)).code == 0; }
        catch (RuntimeException ignored) { return false; }
    }

    /** Index zero means close only. No hotspot commands, rule deletion, or fallback routes. */
    static String command(RootScript.Plan owner, int newIndex, long until) {
        return "set -eu\nTAG=pxt4:" + owner.token + "\nVPN=" + owner.vpnIface
                + "\nDNS=" + owner.dns + "\nIDX=" + newIndex + "\nUNTIL=" + until + "\n"
                + "J=" + RootScript.STATE_FILE + "\nA=" + RootScript.ARM_RESULT + "\n"
                + RootScript.operationLock()
                + "v4() { iptables -w 1 \"$@\"; }\n"
                + "journal=$(cat \"$J\")\n"
                + "exact() { printf '%s\\n' \"$journal\" | grep -Fxq \"$1\"; }\n"
                + "exact \"TAG=$TAG\"; exact \"VPN=$VPN\"; exact \"DNS=$DNS\"; exact TBL=18399; exact PRIO=17690; exact TERM=17691\n"
                + "ap=$(printf '%s\\n' \"$journal\" | sed -n 's/^AP=//p')\n"
                + "printf '%s\\n' \"$ap\" | grep -Eq '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$'\n"
                + "t=$(dumpsys tethering); live=$(printf '%s\\n' \"$t\" | sed -n '/^  Tether state:/,/^  Hardware offload:/p')\n"
                + "entry=$(printf '%s\\n' \"$live\" | grep -E ' - (LocalHotspotState|TetheredState) - ')\n"
                + "[ \"$entry\" = \"    $ap - LocalHotspotState - lastError = 0\" ]\n"
                + "printf '%s\\n' \"$live\" | grep -Fxq '    Upstream wanted: false'\n"
                + "printf '%s\\n' \"$live\" | grep -Fxq '    Current upstream interface(s): null'\n"
                + "aplink=$(ip -o link show dev \"$ap\"); apidx=${aplink%%:*}\n"
                + "grep -Fq \"SNAPSHOT TAG=$TAG AP=$ap APIDX=$apidx \" \"$A\"\n"
                + "gate=$(v4 -S PXT4_G4); [ \"$(printf '%s\\n' \"$gate\" | grep -c '^-A ')\" = 1 ]\n"
                + "hooks=$(v4 -S FORWARD | awk '/^-A / { print; if (++n == 2) exit }')\n"
                + "for d in -i -o; do\n"
                + "  printf '%s\\n' \"$hooks\" | grep -Fxq -- \"-A FORWARD $d $ap -m comment --comment \\\"$TAG\\\" -j PXT4_G4\"\n"
                + "done\n"
                + "if [ \"$IDX\" = 0 ]; then\n"
                + "  if ! v4 -C PXT4_G4 -m comment --comment \"$TAG\" -j DROP; then\n"
                + "    v4 -C PXT4_G4 -m comment --comment \"$TAG\" -j PXT4_A4\n"
                + "    v4 -R PXT4_G4 1 -m comment --comment \"$TAG\" -j DROP\n"
                + "  fi\n"
                + "  v4 -C PXT4_G4 -m comment --comment \"$TAG\" -j DROP; exit\n"
                + "fi\n"
                + "within() { awk -v max=\"$UNTIL\" '{exit !($1 * 1000 < max)}' /proc/uptime; }\n"
                + "within\n"
                + "v4 -C PXT4_G4 -m comment --comment \"$TAG\" -j DROP\n"
                + "[ \"$(cat \"/proc/sys/net/ipv6/conf/$ap/disable_ipv6\")\" = 1 ]\n"
                + "for spec in 'INPUT -i' 'OUTPUT -o' 'FORWARD -i' 'FORWARD -o'; do\n"
                + "  ip6tables -w 1 -C $spec \"$ap\" -m comment --comment \"$TAG\" -j DROP\n"
                + "done\n"
                + "policy=$(ip -4 rule show | awk '/^(17690|17691):/ {$1=$1; print}')\n"
                + "[ \"$policy\" = \"17690: from all iif $ap lookup 18399\n17691: from all iif $ap unreachable\" ]\n"
                + "identity() { vl=$(ip -o link show dev \"$VPN\") && [ \"${vl%%:*}\" = \"$IDX\" ] && printf '%s\\n' \"$vl\" | grep -Eq '<(UP[,>]|[^>]*,UP[,>])'; }\n"
                + "identity\n"
                + (owner.scope == null ? "" : splitResume(owner))
                + "subnet=$(printf '%s\\n' \"$journal\" | sed -n 's/^SUBNET=//p')\n"
                + "snapshot=$(grep -F \"SNAPSHOT TAG=$TAG AP=$ap APIDX=$apidx \" \"$A\")\n"
                + "gw=$(printf '%s\\n' \"$snapshot\" | awk '{for(i=1;i<=NF;i++) if($i ~ /^APIP=/) print substr($i,6)}')\n"
                + "printf '%s\\n' \"$gw\" | grep -Eq '^[0-9.]+$'\n"
                + "v4 -C INPUT -i \"$ap\" -m comment --comment \"$TAG\" -j PXT4_I4\n"
                + "v4 -C PXT4_I4 -m comment --comment \"$TAG\" -j DROP\n"
                + "f=$(v4 -S PXT4_A4); [ \"$(printf '%s\\n' \"$f\" | grep -c '^-A ')\" = 3 ]\n"
                + "v4 -C PXT4_A4 -s \"$subnet\" -i \"$ap\" -o \"$VPN\" -m comment --comment \"$TAG\" -j ACCEPT\n"
                + "v4 -C PXT4_A4 -d \"$subnet\" -i \"$VPN\" -o \"$ap\" -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment \"$TAG\" -j ACCEPT\n"
                + "v4 -C PXT4_A4 -m comment --comment \"$TAG\" -j DROP\n"
                + "v4 -t nat -C POSTROUTING -s \"$subnet\" -o \"$VPN\" -m comment --comment \"$TAG\" -j MASQUERADE\n"
                + "for p in udp tcp; do v4 -t nat -C PREROUTING -s \"$subnet\" -d \"$gw\" -i \"$ap\" -p \"$p\" -m \"$p\" --dport 53 -m comment --comment \"$TAG\" -j DNAT --to-destination \"$DNS\"; done\n"
                + "route=$(ip -4 route show table 18399 | awk '{print}')\n"
                + "expected=\"default dev $VPN table 18399 proto static scope link\"\n"
                + "if [ -z \"$route\" ]; then ip -4 route add table 18399 default dev \"$VPN\" proto static scope link; else [ \"$route\" = \"$expected\" ]; fi\n"
                + "[ \"$(ip -4 route show table all | awk '/ table 18399( |$)/ {$1=$1; print}')\" = \"$expected\" ]\n"
                + "identity; within\n"
                + "v4 -R PXT4_G4 1 -m comment --comment \"$TAG\" -j PXT4_A4\n";
    }

    private static String splitResume(RootScript.Plan plan) {
        return "exact SPLIT=1\nAP=$ap\nTBL=18399\nV4='iptables -w 1'\nALLOW=PXT4_A4\n"
                + SplitIpv4Rules.bindings(plan.scope, plan.physical) + SplitIpv4Rules.UPLINK_CHECK
                + "check_up; exact \"UP_ID=${UP_ID:-0}\"\n"
                + "die() { echo \"VPTFAIL $1\"; exit 1; }\n"
                + "within; identity\n"
                // Existing exact routes may return EEXIST. Require the final exact digest; never replace.
                + SplitIpv4Rules.ROUTES.replaceAll(" \\|\\| die '[^']*'", " || true")
                + SplitIpv4Rules.DIGESTS
                + "exact \"FIB_HASH=$FIB_HASH\"; exact \"ALLOW_HASH=$ALLOW_HASH\"; exact \"NAT_HASH=$NAT_HASH\"\n"
                + "identity; check_up; within\n"
                + "v4 -R PXT4_G4 1 -m comment --comment \"$TAG\" -j PXT4_A4\nexit 0\n";
    }
}
