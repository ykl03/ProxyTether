package com.proxyTether.session;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * Builds the complete forwarding transaction as ONE POSIX shell script.
 *
 * <p>Why one script instead of a sequence of Java calls: OriginOS freezes app processes —
 * measured {@code cgroup.freeze=1} with {@code persist.vivo.support.freeze_fgapp=true}, which
 * freezes even a foreground service, while a partial wake lock is marked DISABLED for a frozen
 * uid. A multi-step Java transaction is suspended between steps and its deadlines burn out while
 * it is merely not scheduled. A single root child keeps running once started, so the whole
 * arm/retire completes without this app being scheduled at all.
 *
 * <p>All caller-supplied text is validated here: interface names match
 * {@code [A-Za-z0-9_][A-Za-z0-9_.-]{0,14}}, IPv4 values are canonical dotted quads, the ownership
 * token is 12 lowercase hex characters, and numeric fields are range-checked. The hotspot SSID and
 * passphrase never appear literally in the script; they are base64-encoded, so no quoting rule can
 * be subverted and no credential is written to a shell history or log.
 */
public final class RootScript {
    public static final String STATE_DIR = "/data/local/tmp/proxytether";
    public static final String STATE_FILE = STATE_DIR + "/session.env";
    public static final String SECRET_FILE = STATE_DIR + "/hotspot.b64";
    public static final String ARM_SCRIPT = STATE_DIR + "/arm.sh";
    public static final String RETIRE_SCRIPT = STATE_DIR + "/retire.sh";
    /** Where a detached transaction writes its own stdout. */
    public static final String ARM_RESULT = STATE_DIR + "/arm.out";
    public static final String RETIRE_RESULT = STATE_DIR + "/retire.out";
    /** Printed by a successful transaction; any other outcome is a failure. */
    public static final String OK = "VPTOK";

    private RootScript() { }

    /** Immutable, already-validated inputs captured before the hotspot is touched. */
    public static final class Plan {
        public final String token;
        public final String vpnIface;
        public final int vpnIndex;
        public final String dns;
        public final int table;
        public final int lookupPrio;
        public final int terminalPrio;
        final Ipv4PrefixSet scope;
        final ProxyNetworkProfile.Physical physical;

        public Plan(String token, String vpnIface, int vpnIndex, String dns,
                    int table, int lookupPrio, int terminalPrio) {
            this(token, vpnIface, vpnIndex, dns, table, lookupPrio, terminalPrio, null, null);
        }

        Plan(String token, String vpnIface, int vpnIndex, String dns, int table,
             int lookupPrio, int terminalPrio, Ipv4PrefixSet scope, ProxyNetworkProfile.Physical physical) {
            this.token = hex12(token);
            this.vpnIface = iface(vpnIface);
            this.dns = ipv4(dns);
            this.table = range(table, 1, 65535, "table");
            this.lookupPrio = range(lookupPrio, 1, 32765, "lookup priority");
            this.terminalPrio = range(terminalPrio, 2, 32766, "terminal priority");
            this.vpnIndex = range(vpnIndex, 1, Integer.MAX_VALUE, "ifindex");
            if (scope != null && (scope.vpn.isEmpty() || (!scope.direct.isEmpty() && physical == null)
                    || (physical != null && physical.iface.equals(this.vpnIface)))) {
                throw new IllegalArgumentException("Invalid split routing binding");
            }
            this.scope = scope;
            this.physical = physical;
        }
    }

    /** Base64 blobs for the hotspot credentials, so arbitrary characters are safe. */
    public static String secrets(String ssid, String passphrase) {
        if (ssid == null || ssid.isEmpty()) throw new IllegalArgumentException("Missing SSID");
        String pass = passphrase == null ? "" : passphrase;
        String kind = pass.isEmpty() ? "open" : "wpa2";
        return "SSID_B64=" + Base64.getEncoder().encodeToString(ssid.getBytes(java.nio.charset.StandardCharsets.UTF_8))
                + "\nPASS_B64=" + Base64.getEncoder().encodeToString(pass.getBytes(java.nio.charset.StandardCharsets.UTF_8))
                + "\nSEC=" + kind + "\n";
    }

    private static String tag(Plan plan) { return "pxt4:" + plan.token; }

    /** Root-only cache so the tile still works after this process is reclaimed. */
    public static final String CREDENTIAL_FILE = STATE_DIR + "/credentials.b64";

    /** Writes the reported credentials where only root can read them. */
    public static String persistSecrets(String ssid, String passphrase) {
        if (ssid == null || ssid.isEmpty()) throw new IllegalArgumentException("Missing SSID");
        String body = secrets(ssid, passphrase == null ? "" : passphrase);
        // Escaping is unnecessary: the body is base64 plus a fixed SEC= token.
        return "mkdir -p " + STATE_DIR + " || exit 1\n"
                + "umask 077\n"
                + "cat > " + CREDENTIAL_FILE + " <<'VPTCRE'\n" + body + "VPTCRE\n"
                + "chmod 600 " + CREDENTIAL_FILE + "\n"
                + "echo VPTOK\n";
    }

    /** Prints the cached credentials for the app to decode, or nothing when absent. */
    public static String readSecrets() {
        return "F=" + CREDENTIAL_FILE + "\n"
                + "[ -f \"$F\" ] || exit 1\n"
                + "[ \"$(stat -c '%u:%a' \"$F\")\" = 0:600 ] || exit 1\n"
                + "cat \"$F\"\n";
    }

    /** Removes the cached credentials; called when sharing is retired. */
    static String clearSecrets() {
        return "rm -f " + CREDENTIAL_FILE + "\n";
    }

    /** Same cross-process lock for arm, retire, reconnect, and manual record cleanup. */
    static String operationLock() {
        return "lockdir=" + STATE_DIR + "\n"
                + "[ ! -L \"$lockdir\" ] && [ \"$(stat -c '%u:%a' \"$lockdir\" 2>/dev/null)\" = 0:755 ]"
                + " || { echo 'VPTFAIL 无法验证共享状态目录'; exit 1; }\n"
                + "[ ! -L \"$lockdir/.oplock\" ] || exit 1\n"
                + "if [ -e \"$lockdir/.oplock\" ]; then [ -f \"$lockdir/.oplock\" ] && "
                + "[ \"$(stat -c '%u:%a' \"$lockdir/.oplock\")\" = 0:600 ] || exit 1; fi\n"
                + "umask 077\nexec 9>>\"$lockdir/.oplock\"\n"
                + "flock -xn 0 <&9 || { echo 'VPTFAIL 正在切换共享，请稍后再试'; exit 1; }\n";
    }

    /** Arms the session. The gate is installed closed and only opened after every readback passes. */
    public static String arm(Plan plan) {
        String tag = tag(plan);
        StringBuilder s = new StringBuilder(6144);
        s.append("#!/system/bin/sh\nset -u\n");
        s.append("TAG=").append(tag).append('\n');
        s.append("VPN=").append(plan.vpnIface).append('\n');
        s.append("VPNIDX=").append(plan.vpnIndex).append('\n');
        s.append("DNS=").append(plan.dns).append('\n');
        s.append("TBL=").append(plan.table).append('\n');
        s.append("PRIO=").append(plan.lookupPrio).append('\n');
        s.append("TERM=").append(plan.terminalPrio).append('\n');
        s.append("GATE=PXT4_G4\nALLOW=PXT4_A4\nINCH=PXT4_I4\n");
        s.append("V4=\"iptables -w 2\"\nV6=\"ip6tables -w 2\"\n");
        s.append("STATEDIR=").append(STATE_DIR).append('\n');
        s.append("STATEFILE=").append(STATE_FILE).append('\n');
        s.append("SECRETFILE=").append(SECRET_FILE).append('\n');
        s.append("FIB_COUNT=").append(plan.scope == null ? 1 : plan.scope.vpn.size() + plan.scope.direct.size()).append('\n');
        s.append("NAT_COUNT=").append(plan.physical == null ? 3 : 4).append('\n');
        if (plan.scope != null) s.append(SplitIpv4Rules.bindings(plan.scope, plan.physical)).append(SplitIpv4Rules.UPLINK_CHECK);
        s.append(HELPERS);

        s.append("mkdir -p \"$STATEDIR\" || die '无法创建状态目录'\n");
        // Traversable and listable by all, writable only by root: the app needs to observe the
        // session file, never to modify it.
        s.append(operationLock());
        s.append("chmod 755 \"$STATEDIR\" 2>/dev/null || true\n");

        // Refuse before installing the rollback trap. Everything below this point may create
        // artifacts, so a failure there must roll back; a refusal up here must not, because the
        // only tagged state at this moment belongs to a session that is still valid. Registering
        // the trap first meant a stray "arm" request on an already-armed device wiped the live
        // session instead of leaving it alone.
        s.append("if $V4 -S 2>/dev/null | grep -q 'pxt4:' || $V6 -S 2>/dev/null | grep -q 'pxt4:'; then\n");
        s.append("  echo \"VPTFAIL 已有共享会话在运行；如需重开请先关闭\" >&2\n");
        s.append("  exit 21\n");
        s.append("fi\n");
        s.append("if ip -4 rule show 2>/dev/null | grep -qE \"^($PRIO|$TERM):\"; then\n");
        s.append("  echo \"VPTFAIL 策略优先级已被占用\" >&2\n");
        s.append("  exit 22\n");
        s.append("fi\n");
        s.append("[ -f \"$SECRETFILE\" ] || { echo \"VPTFAIL 缺少热点凭据文件\" >&2; exit 23; }\n");
        s.append("[ ! -e \"$STATEFILE\" ] && [ ! -L \"$STATEFILE\" ] || die '存在未清理的旧共享记录'\n");
        // Pipe, never capture: `ip -4 route show table all` is easily hundreds of KB and mksh
        // refuses to expand it as a single argument ("Argument list too long").
        s.append("if ip -4 route show table all 2>/dev/null | grep -Eq \" table $TBL( |$)\"; then die '共享路由表已被占用'; fi\n");
        if (plan.scope != null) s.append("check_up || die 'Android 普通上游已改变，请重新开启'\n");

        // A failure after the first mutation must not leave a half-built session behind. The
        // rollback is defined here, before anything is touched, and the EXIT trap runs it on any
        // non-zero exit. Rollback itself is best effort: it must never mask the original reason.
        s.append("cleanup_partial() {\n");
        s.append("  trap - EXIT\n");
        s.append("  if [ \"${STARTED_LOCAL:-0}\" = 1 ]; then cmd wifi stop-lohs >/dev/null 2>&1; wait_ap_gone || { echo 'VPTNOTE 热点未确认关闭，保留保护规则'; return; }; fi\n");
        s.append("  $V4 -S FORWARD 2>/dev/null | grep -qF -- \"$TAG\" && del_tagged '' FORWARD\n");
        s.append("  $V4 -S INPUT 2>/dev/null | grep -qF -- \"$TAG\" && del_tagged '' INPUT\n");
        s.append("  del_tagged_v6 OUTPUT\n");
        s.append("  del_tagged_v6 INPUT\n");
        s.append("  del_tagged_v6 FORWARD\n");
        s.append("  del_tagged nat PREROUTING\n");
        s.append("  del_tagged nat POSTROUTING\n");
        s.append("  if [ -n \"${AP:-}\" ]; then\n");
        s.append("    del_tagged '' \"$GATE\"\n");
        s.append("    del_tagged '' \"$ALLOW\"\n");
        s.append("    del_tagged '' \"$INCH\"\n");
        s.append("    ip -4 rule del priority \"$PRIO\" iif \"$AP\" lookup \"$TBL\" 2>/dev/null || true\n");
        s.append("    ip -4 rule del priority \"$TERM\" iif \"$AP\" unreachable 2>/dev/null || true\n");
        s.append("    ip -4 route del table \"$TBL\" default dev \"$VPN\" proto static scope link 2>/dev/null || true\n");
        if (plan.scope != null) s.append("    remove_split_routes || return\n");
        s.append("    for c in \"$ALLOW\" \"$INCH\" \"$GATE\"; do\n");
        s.append("      if $V4 -S \"$c\" >/dev/null 2>&1 && [ \"$($V4 -S \"$c\" | grep -c '^-A ')\" = 0 ]; then\n");
        s.append("        $V4 -X \"$c\" 2>/dev/null || true\n");
        s.append("      fi\n");
        s.append("    done\n");
        s.append("  fi\n");
        s.append("  rm -f \"$STATEFILE\"\n");
        s.append("  echo CLEANED_PARTIAL >&2\n");
        s.append("}\n");
        s.append("trap 'cleanup_partial' EXIT\n");
        s.append("AP=\n");
        s.append("echo STEP prepare\n");

        // The refusals above already ran before the trap was armed, so nothing here re-checks
        // ownership; from this point every failure is ours to undo.
        s.append(". \"$SECRETFILE\"\n");
        s.append("SSID=$(printf '%s' \"$SSID_B64\" | base64 -d)\n");
        s.append("PASS=$(printf '%s' \"$PASS_B64\" | base64 -d)\n");
        s.append("[ -n \"$SSID\" ] || die '热点名称为空'\n");

        // Recreate the hotspot so clients re-read their network configuration. Local-only mode is
        // required: with no global upstream the BPF forwarding maps stay empty, which was measured
        // on this device and is what makes the accelerated path unable to carry traffic.
        s.append("echo STEP stop-hotspot\n");
        s.append("cmd wifi stop-lohs >/dev/null 2>&1 || true\n");
        s.append("cmd wifi stop-softap >/dev/null 2>&1 || true\n");
        s.append("wait_ap_gone || die '热点无法关闭'\n");

        s.append("echo STEP start-hotspot\nSTARTED_LOCAL=1\n");
        s.append("cmd wifi start-lohs \"$SSID\" \"$SEC\" \"$PASS\" >/dev/null 2>&1 || true\n");
        s.append("AP=$(wait_ap_up) || die '热点未能就绪'\n");
        if (plan.scope != null) s.append("live=$(tether_section) || die '无法核验隔离热点'; printf '%s\\n' \"$live\" | grep -Fxq \"    $AP - LocalHotspotState - lastError = 0\" || die '热点不是隔离模式'; printf '%s\\n' \"$live\" | grep -Fxq '    Current upstream interface(s): null' || die '系统热点已存在转发上游'\n");
        s.append("APIDX=$(ifindex \"$AP\")\n");
        s.append("[ -n \"$APIDX\" ] || die '接口索引不可用'\n");
        s.append("ADDR=$(ip -4 -o addr show dev \"$AP\" 2>/dev/null | awk '{print $4}' | head -1)\n");
        s.append("[ -n \"$ADDR\" ] || die '下游没有 IPv4 地址'\n");
        s.append("APIP=${ADDR%/*}\nPREFIX=${ADDR#*/}\n");
        s.append("SUBNET=$(mask \"$APIP\" \"$PREFIX\")\n");

        // No global prefix on the downstream means no client can be addressed over IPv6 at all.
        s.append("echo STEP disable-downstream-ipv6\n");
        s.append("echo 1 > \"/proc/sys/net/ipv6/conf/$AP/disable_ipv6\" || die '无法关闭下游 IPv6'\n");
        s.append("[ \"$(cat \"/proc/sys/net/ipv6/conf/$AP/disable_ipv6\")\" = 1 ] || die 'IPv6 关闭未生效'\n");
        s.append("if ip -6 -o addr show dev \"$AP\" 2>/dev/null | grep -q 'scope global'; then\n");
        s.append("  die '下游仍存在全局 IPv6 地址'\nfi\n");

        s.append("echo STEP closed-gate\n");
        s.append("$V4 -N \"$GATE\" || die '拦截链已存在'\n");
        s.append("$V4 -A \"$GATE\" -m comment --comment \"$TAG\" -j DROP || die '拦截规则写入失败'\n");
        s.append("$V4 -I FORWARD 1 -i \"$AP\" -m comment --comment \"$TAG\" -j \"$GATE\" || die '入向挂钩失败'\n");
        s.append("$V4 -I FORWARD 1 -o \"$AP\" -m comment --comment \"$TAG\" -j \"$GATE\" || die '出向挂钩失败'\n");

        s.append("echo STEP input-isolation\n");
        s.append("$V4 -N \"$INCH\" || die '隔离链已存在'\n");
        s.append("$V4 -A \"$INCH\" -p udp -m udp --sport 68 --dport 67 -m comment --comment \"$TAG\" -j ACCEPT || die 'DHCP 放行失败'\n");
        s.append("$V4 -A \"$INCH\" -m comment --comment \"$TAG\" -j DROP || die '隔离规则写入失败'\n");
        s.append("$V4 -I INPUT 1 -i \"$AP\" -m comment --comment \"$TAG\" -j \"$INCH\" || die '输入挂钩失败'\n");

        s.append("echo STEP ipv6-guards\n");
        s.append("$V6 -I OUTPUT 1 -o \"$AP\" -m comment --comment \"$TAG\" -j DROP || die 'IPv6 出向拦截失败'\n");
        s.append("$V6 -I INPUT 1 -i \"$AP\" -m comment --comment \"$TAG\" -j DROP || die 'IPv6 入向拦截失败'\n");
        s.append("$V6 -I FORWARD 1 -i \"$AP\" -m comment --comment \"$TAG\" -j DROP || die 'IPv6 转发拦截失败'\n");
        s.append("$V6 -I FORWARD 1 -o \"$AP\" -m comment --comment \"$TAG\" -j DROP || die 'IPv6 回程拦截失败'\n");

        s.append("echo STEP policy-route\n");
        s.append("ip -4 rule add priority \"$PRIO\" iif \"$AP\" lookup \"$TBL\" || die '策略路由失败'\n");
        if (plan.scope == null) s.append("ip -4 route add table \"$TBL\" default dev \"$VPN\" proto static scope link || die '隧道路由失败'\n");
        else {
            s.append("[ \"$(ifindex \"$VPN\")\" = \"$VPNIDX\" ] && check_up || die 'VPN 或普通上游接口已改变'\n");
            s.append(SplitIpv4Rules.ROUTES);
        }
        s.append("ip -4 rule add priority \"$TERM\" iif \"$AP\" unreachable || die '兜底策略失败'\n");

        s.append("echo STEP tunnel-path\n");
        s.append("$V4 -N \"$ALLOW\" || die '放行链已存在'\n");
        if (plan.scope == null) {
            s.append("$V4 -A \"$ALLOW\" -s \"$SUBNET\" -i \"$AP\" -o \"$VPN\" -m comment --comment \"$TAG\" -j ACCEPT || die '出向放行失败'\n");
            s.append("$V4 -A \"$ALLOW\" -d \"$SUBNET\" -i \"$VPN\" -o \"$AP\" -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment \"$TAG\" -j ACCEPT || die '回程放行失败'\n");
        } else s.append(SplitIpv4Rules.FILTER);
        s.append("$V4 -A \"$ALLOW\" -m comment --comment \"$TAG\" -j DROP || die '放行链兜底失败'\n");
        s.append("$V4 -t nat -A POSTROUTING -s \"$SUBNET\" -o \"$VPN\" -m comment --comment \"$TAG\" -j MASQUERADE || die '地址转换失败'\n");
        s.append("for P in udp tcp; do\n");
        s.append("  $V4 -t nat -A PREROUTING -s \"$SUBNET\" -d \"$APIP\" -i \"$AP\" -p $P -m $P --dport 53 ")
                .append("-m comment --comment \"$TAG\" -j DNAT --to-destination \"$DNS\" || die 'DNS 重定向失败'\n");
        s.append("done\n");

        if (plan.scope != null) s.append(SplitIpv4Rules.DIRECT_NAT);
        s.append("echo STEP verify\n");
        s.append("verify_armed || die '读回校验失败'\n");
        if (plan.scope != null) s.append(SplitIpv4Rules.DIGESTS);

        s.append("{\n");
        s.append("  echo \"TAG=$TAG\"\n  echo \"AP=$AP\"\n  echo \"SUBNET=$SUBNET\"\n");
        s.append("  echo \"VPN=$VPN\"\n  echo \"DNS=$DNS\"\n  echo \"TBL=$TBL\"\n");
        s.append("  echo \"PRIO=$PRIO\"\n  echo \"TERM=$TERM\"\n");
        if (plan.scope != null) {
            s.append("  echo \"SPLIT=1\"\n  echo \"UP_ID=${UP_ID:-0}\"\n  echo \"FIB_HASH=$FIB_HASH\"\n  echo \"ALLOW_HASH=$ALLOW_HASH\"\n  echo \"NAT_HASH=$NAT_HASH\"\n");
        }
        s.append("} > \"$STATEFILE\" || die '状态文件写入失败'\n");
        // World-readable (not writable) so the app's own uid can decide whether a session is
        // armed after a freeze has erased its memory. It holds no secret: interface names, a
        // private subnet, the DNS address and the ownership token.
        s.append("chmod 644 \"$STATEFILE\" 2>/dev/null || true\n");

        // Opening the gate is the single activation step, and it happens last.
        if (plan.scope != null) s.append("[ \"$(ifindex \"$VPN\")\" = \"$VPNIDX\" ] && check_up || die '放行前网络已改变'\n");
        s.append("echo STEP open-gate\n");
        s.append("$V4 -R \"$GATE\" 1 -m comment --comment \"$TAG\" -j \"$ALLOW\" || die '放行链替换失败'\n");
        s.append("verify_open || die '放行校验失败'\n");
        s.append("rm -f \"$SECRETFILE\"\n");
        // Success disarms the rollback: everything must stay installed.
        s.append("trap - EXIT\n");

        s.append("echo \"SNAPSHOT TAG=$TAG AP=$AP APIDX=$APIDX APIP=$APIP SUBNET=$SUBNET VPN=$VPN DNS=$DNS TBL=$TBL\"\n");
        s.append("echo ").append(OK).append('\n');
        return s.toString();
    }

    /** Retires the session. The hotspot stops first so nothing is routed while the path is removed. */
    public static String retire() {
        StringBuilder s = new StringBuilder(4096);
        s.append("#!/system/bin/sh\nset -u\n");
        s.append("V4=\"iptables -w 2\"\nV6=\"ip6tables -w 2\"\n");
        s.append("GATE=PXT4_G4\nALLOW=PXT4_A4\nINCH=PXT4_I4\n");
        s.append("STATEFILE=").append(STATE_FILE).append('\n');
        s.append(HELPERS);
        s.append(operationLock());

        // A missing state file plus no tagged rules means nothing to undo; that is success, so a
        // partial arm can still be cleaned up and a retry stays idempotent.
        s.append("if [ ! -f \"$STATEFILE\" ]; then\n");
        // No state file but tagged rules present: recover by discovering what we can from the
        // live kernel instead of refusing. Refusing here would strand a half-built session
        // forever, which is worse than a best-effort but verified cleanup.
        s.append("  if $V4 -S 2>/dev/null | grep -q 'pxt4:' || $V6 -S 2>/dev/null | grep -q 'pxt4:'; then\n");
        s.append("    echo STEP recover-without-state\n");
        s.append("    TAG=$($V6 -S 2>/dev/null | grep -oE 'pxt4:[a-f0-9]{12}' | head -1)\n");
        s.append("    [ -n \"$TAG\" ] || TAG=$($V4 -S 2>/dev/null | grep -oE 'pxt4:[a-f0-9]{12}' | head -1)\n");
        s.append("    [ -n \"$TAG\" ] || die '存在残留规则但无法确定归属标记'\n");
        // Derive the interface from any rule carrying our tag, not only the FORWARD hook: a
        // previous partial retirement removes the hooks first, and the chain-internal rules still
        // name the downstream via -i/-o. Searching only FORWARD made recovery impossible exactly
        // in the case it exists for. A chain verdict (-j PXT4_*) never matches the interface
        // pattern, because that requires a literal -i/-o followed by one word.
        s.append("    AP=$({ $V4 -S 2>/dev/null; $V6 -S 2>/dev/null; } | grep -F -- \"$TAG\" ")
                .append("| grep -oE '(^| )-[io] [A-Za-z0-9_][A-Za-z0-9_.-]*' ")
                .append("| head -1 | awk '{print $2}')\n");
        s.append("    if [ -z \"$AP\" ]; then\n");
        // The tag was armed on a hotspot downstream. Prefer the interface the tag was actually
        // installed on by looking for our own chain verdicts, which never name a VPN uplink.
        s.append("      AP=$({ $V4 -S 2>/dev/null; $V6 -S 2>/dev/null; } | grep -F -- \"$TAG\" ")
                .append("| grep -oE '-(i|o) (ap_br_|softap|wlan)[A-Za-z0-9_.-]*' ")
                .append("| head -1 | awk '{print $2}')\n");
        s.append("    fi\n");
        // Never guess a VPN uplink: deleting rules keyed to the tunnel interface would be wrong.
        s.append("    case \"${AP:-}\" in\n");
        s.append("      ap_br_*|softap*|wlan[0-9]*) : ;;\n");
        s.append("      *) AP=\"\";;\n");
        s.append("    esac\n");
        s.append("    [ -n \"$AP\" ] || die '存在残留规则但无法确定下游接口'\n");
        s.append("    # Recover the private table and priorities from the live policy list, falling back to\n");
        s.append("    # the reserved constants when the policy was already removed.\n");
        s.append("    PRIO=$(ip -4 rule show 2>/dev/null | sed -n 's/^\\([0-9][0-9]*\\):.*iif '\"$AP\"'.*/\\1/p' | head -1)\n");
        s.append("    [ -n \"${PRIO:-}\" ] || PRIO=17690\n");
        s.append("    TERM=$(ip -4 rule show 2>/dev/null | grep -F \"iif $AP unreachable\" ")
                .append("| sed -n 's/^\\([0-9][0-9]*\\):.*/\\1/p' | head -1)\n");
        s.append("    [ -n \"${TERM:-}\" ] || TERM=17691\n");
        s.append("    TBL=$(ip -4 rule show 2>/dev/null | sed -n 's/.*lookup \\([0-9][0-9]*\\).*/\\1/p' | head -1)\n");
        s.append("    [ -n \"${TBL:-}\" ] || TBL=18399\n");
        s.append("    SUBNET=$($V4 -t nat -S POSTROUTING 2>/dev/null | grep -F -- \"$TAG\" | grep -oE '\\-s [0-9./]+' | head -1 | cut -d' ' -f2)\n");
        s.append("    VPN=$($V4 -t nat -S POSTROUTING 2>/dev/null | grep -F -- \"$TAG\" | grep -oE '\\-o [A-Za-z0-9_.-]+' | head -1 | cut -d' ' -f2)\n");
        s.append("    DNS=0.0.0.0\n");
        s.append("    echo \"RECOVER tag=$TAG ap=$AP prio=${PRIO:-0} tbl=${TBL:-0} subnet=${SUBNET:-} vpn=${VPN:-}\"\n");
        s.append("    RECOVERED=1\n");
        s.append("  else\n");
        s.append("    echo NOTHING_TO_DO\n  echo ").append(OK).append("\n  exit 0\n");
        s.append("  fi\n");
        s.append("else\n");
        s.append("  . \"$STATEFILE\"\n");
        s.append("  RECOVERED=0\n");
        s.append("fi\n");

        s.append("[ \"$TBL\" = 18399 ] && [ \"$PRIO\" = 17690 ] && [ \"$TERM\" = 17691 ] || die '旧会话路由归属无法确认'\n");
        s.append("echo STEP stop-hotspot\n");
        s.append("live=$(tether_section) || die '无法核验当前热点'\n");
        s.append("rows=$(printf '%s\\n' \"$live\" | grep -E ' - (LocalHotspotState|TetheredState) - ' || true)\n");
        // Only a LocalOnlyHotspot on our own AP is ours to stop. A TetheredState hotspot belongs to
        // the platform (the user's ordinary hotspot): removing our tagged rules is required so it
        // stops being filtered and so the next enable is not blocked, but it must keep running.
        s.append("OURS=0\n");
        s.append("if [ -n \"$rows\" ]; then\n");
        s.append("  if [ \"$rows\" = \"    $AP - LocalHotspotState - lastError = 0\" ]; then OURS=1; cmd wifi stop-lohs >/dev/null 2>&1 || die '关闭隔离热点失败'; fi\n");
        s.append("  printf '%s\\n' \"$rows\" | grep -q ' - TetheredState - ' && { echo 'VPTNOTE ordinary hotspot is live; keeping it'; OURS=2; }\n");
        s.append("  [ \"$OURS\" = 0 ] && die '存在其他热点，未切换或撤销'\n");
        s.append("fi\n");
        // When the platform already destroyed the AP, there is no hotspot left to stop; the rules
        // still have to go, otherwise they orphan and block the next enable.
        s.append("if [ -z \"$rows\" ]; then echo 'VPTNOTE ap already gone; removing rules only'; fi\n");
        // Do not wait for an ordinary hotspot to disappear: it is not going to.
        s.append("if [ \"$OURS\" != 2 ]; then wait_ap_gone || die '热点未关闭，暂不撤销规则'; fi\n");

        s.append("echo STEP remove-hooks\n");
        s.append("del_rule FORWARD -i \"$AP\" -m comment --comment \"$TAG\" -j \"$GATE\"\n");
        s.append("del_rule FORWARD -o \"$AP\" -m comment --comment \"$TAG\" -j \"$GATE\"\n");
        s.append("del_rule INPUT -i \"$AP\" -m comment --comment \"$TAG\" -j \"$INCH\"\n");

        s.append("echo STEP remove-ipv6-guards\n");
        s.append("del_v6 OUTPUT -o\n");
        s.append("del_v6 INPUT -i\n");
        s.append("del_v6 FORWARD -i\n");
        s.append("del_v6 FORWARD -o\n");

        s.append("echo STEP remove-policy-route\n");
        s.append("if [ \"${PRIO:-0}\" != 0 ] && [ -n \"$AP\" ]; then\n");
        s.append("  ip -4 rule del priority \"$PRIO\" iif \"$AP\" lookup \"${TBL:-18399}\" 2>/dev/null || true\n");
        s.append("fi\n");
        s.append("if [ \"${TERM:-0}\" != 0 ] && [ -n \"$AP\" ]; then\n");
        s.append("  ip -4 rule del priority \"$TERM\" iif \"$AP\" unreachable 2>/dev/null || true\n");
        s.append("fi\n");
        s.append("if [ -n \"${TBL:-}\" ] && [ -n \"${VPN:-}\" ]; then\n");
        s.append("  ip -4 route del table \"$TBL\" default dev \"$VPN\" proto static scope link 2>/dev/null || true\n");
        s.append("fi\n");
        s.append("if [ \"${SPLIT:-0}\" = 1 ]; then remove_split_routes || die '未确认撤销分流路由'; fi\n");

        s.append("echo STEP remove-nat\n");
        s.append("purge_tagged nat PREROUTING\n");
        s.append("purge_tagged nat POSTROUTING\n");

        s.append("echo STEP remove-chains\n");
        // A chain cannot be deleted while it still holds rules, and only tagged rules belong to
        // us. Empty each owned chain first, then drop it; anything unexpected keeps the chain.
        s.append("for c in \"$ALLOW\" \"$INCH\" \"$GATE\"; do\n");
        s.append("  del_tagged '' \"$c\"\n");
        s.append("done\n");
        s.append("drop_chain \"$ALLOW\"\n");
        s.append("drop_chain \"$INCH\"\n");
        s.append("drop_chain \"$GATE\"\n");

        s.append("echo STEP restore-ipv6\n");
        // Only undo the block we placed. Re-enabling IPv6 on an interface we did not disable would
        // silently change the user's ordinary hotspot.
        s.append("if [ \"${OURS:-0}\" = 1 ] && [ -e \"/proc/sys/net/ipv6/conf/$AP/disable_ipv6\" ]; then\n");
        s.append("  echo 0 > \"/proc/sys/net/ipv6/conf/$AP/disable_ipv6\" 2>/dev/null || true\n");
        s.append("fi\n");

        s.append("echo STEP verify-clean\n");
        s.append("verify_clean || die '撤销未完成，保留状态供重试'\n");
        s.append("rm -f \"$STATEFILE\"\n");
        s.append("echo ").append(OK).append('\n');
        return s.toString();
    }

    /** Shared shell helpers. No external dependencies beyond toybox. */
    private static final String HELPERS =
            "die() { echo \"VPTFAIL $1\" >&2; exit 1; }\n"
            + "ifindex() { ip -o link show dev \"$1\" 2>/dev/null | sed -n 's/^\\([0-9][0-9]*\\): .*/\\1/p' | head -1; }\n"
            + "mask() { echo \"$1\" | awk -F. -v p=\"$2\" '{ printf \"%s.%s.%s.0/%s\", $1, $2, $3, p }'; }\n"
            // Field-based parsing on purpose: toybox sed silently fails to match GNU-style
            // alternation "\\(A\\|B\\)" (it returns success with no output), which previously made
            // this helper return an empty list and every hotspot wait time out.
            + "tether_section() { raw=$(dumpsys tethering 2>/dev/null) || return 1; section=$(printf '%s\\n' \"$raw\" | sed -n '/^  Tether state:/,/^  Hardware offload:/p'); printf '%s\\n' \"$section\" | grep -Fxq '  Hardware offload:' || return 1; printf '%s\\n' \"$section\"; }\n"
            + "hosts_up() { raw=$(tether_section) || return 1; printf '%s\\n' \"$raw\""
            + " | awk '$2 == \"-\" && ($3 == \"TetheredState\" || $3 == \"LocalHotspotState\")"
            + " && $4 == \"-\" && $5 == \"lastError\" { print $1 }'; }\n"
            + "wait_ap_gone() { i=0; while [ $i -lt 45 ]; do"
            + " h=$(hosts_up) || return 1; if [ -z \"$h\" ]; then return 0; fi; sleep 1; i=$((i+1)); done; return 1; }\n"
            + "wait_ap_up() { i=0; while [ $i -lt 60 ]; do"
            + " for c in $(hosts_up); do"
            + " if ip -o link show dev \"$c\" 2>/dev/null | grep -q '<[^>]*UP'"
            + " && ip -4 -o addr show dev \"$c\" 2>/dev/null | grep -q ' inet '; then echo \"$c\"; return 0; fi; done;"
            + " sleep 1; i=$((i+1)); done; return 1; }\n"
            + "remove_split_routes() { [ \"$TBL\" = 18399 ] || return 1; routes=$(ip -4 route show table all proto 99) || return 1; prefixes=$(printf '%s\\n' \"$routes\" | awk '/ table 18399( |$)/ {print $1}'); for prefix in $prefixes; do case \"$prefix\" in default|[0-9]*.[0-9]*.[0-9]*.[0-9]*) ;; *) return 1;; esac; ip -4 route del table 18399 \"$prefix\" proto 99 || return 1; done; }\n"
            + "del_rule() { ch=$1; shift; while $V4 -C \"$ch\" \"$@\" 2>/dev/null; do $V4 -D \"$ch\" \"$@\" || return 1; done; }\n"
            + "del_v6() { ch=$1; dir=$2; while $V6 -C \"$ch\" \"$dir\" \"$AP\" -m comment --comment \"$TAG\" -j DROP 2>/dev/null; do"
            + " $V6 -D \"$ch\" \"$dir\" \"$AP\" -m comment --comment \"$TAG\" -j DROP || return 1; done; }\n"
            // Delete one tagged rule from a table/chain by re-using the exact printed text with
            // "-A " rewritten to "-D " and re-parsed through the shell, so quoting survives.
            // A naive ${line#-A chain} split loses the quotes around the comment and the delete
            // silently fails, which is how a failed arm used to leave rules behind.
            + "del_tagged() { tb=$1; ch=$2; n=0;"
            + " while [ $n -lt 520 ]; do n=$((n+1));"
            + " if [ -n \"$tb\" ]; then ln=$($V4 -t \"$tb\" -S \"$ch\" 2>/dev/null | grep -F -- \"$TAG\" | head -1);"
            + " else ln=$($V4 -S \"$ch\" 2>/dev/null | grep -F -- \"$TAG\" | head -1); fi;"
            + " [ -n \"$ln\" ] || return 0;"
            + " rest=$(printf '%s' \"$ln\" | sed \"s/^-A $ch //\" | tr -d '\\\"');"
            + " printf '%s\\n' \"$rest\" | grep -Eq '^[-A-Za-z0-9 _.,:/]+$' || return 1;"
            + " if [ -n \"$tb\" ]; then $V4 -t \"$tb\" -D \"$ch\" $rest || return 1;"
            + " else $V4 -D \"$ch\" $rest || return 1; fi;"
            + " done; return 1; }\n"
            + "del_tagged_v6() { ch=$1; n=0;"
            + " while [ $n -lt 520 ]; do n=$((n+1));"
            + " ln=$($V6 -S \"$ch\" 2>/dev/null | grep -F -- \"$TAG\" | head -1);"
            + " [ -n \"$ln\" ] || return 0;"
            + " rest=$(printf '%s' \"$ln\" | sed \"s/^-A $ch //\");"
            + " eval \"$V6 -D $ch $rest\" || return 1;"
            + " done; return 1; }\n"
            + "purge_tagged() { del_tagged \"$1\" \"$2\"; }\n"
            + "drop_chain() { $V4 -S \"$1\" >/dev/null 2>&1 || return 0;"
            + " n=$($V4 -S \"$1\" | grep -c '^-A ');"
            + " if [ \"$n\" != 0 ]; then echo \"VPTNOTE chain non-empty, kept: $1\" >&2; return 1; fi;"
            + " $V4 -X \"$1\"; }\n"
            + "verify_armed() {\n"
            + "  [ \"$($V6 -S | grep -cF -- \"$TAG\")\" -ge 4 ] || return 1\n"
            + "  [ \"$(ip -4 rule show | grep -c \"^$PRIO:\")\" = 1 ] || return 1\n"
            + "  [ \"$(ip -4 rule show | grep -c \"^$TERM:\")\" = 1 ] || return 1\n"
            + "  [ \"$(ip -4 route show table \"$TBL\" | wc -l)\" = \"$FIB_COUNT\" ] || return 1\n"
            + "  [ \"$($V4 -t nat -S | grep -cF -- \"$TAG\")\" = \"$NAT_COUNT\" ] || return 1\n"
            + "  [ \"$(cat \"/proc/sys/net/ipv6/conf/$AP/disable_ipv6\")\" = 1 ] || return 1\n"
            + "  return 0\n}\n"
            + "verify_open() { $V4 -S \"$GATE\" | grep -q -- \"-j $ALLOW\" || return 1;"
            + " $V4 -S FORWARD | head -2 | grep -q -- \"$GATE\" || return 1; return 0; }\n"
            + "verify_clean() {\n"
            + "  [ \"$($V6 -S | grep -cF -- \"$TAG\")\" = 0 ] || return 1\n"
            + "  [ \"$($V4 -S | grep -cF -- \"$TAG\")\" = 0 ] || return 1\n"
            + "  [ \"$($V4 -t nat -S | grep -cF -- \"$TAG\")\" = 0 ] || return 1\n"
            + "  if [ \"${PRIO:-0}\" != 0 ]; then\n"
            + "    [ \"$(ip -4 rule show | grep -c \"^$PRIO:\")\" = 0 ] || return 1\n"
            + "  fi\n"
            + "  if [ \"${TERM:-0}\" != 0 ]; then\n"
            + "    [ \"$(ip -4 rule show | grep -c \"^$TERM:\")\" = 0 ] || return 1\n"
            + "  fi\n"
            + "  if [ -n \"${TBL:-}\" ]; then\n"
            + "    [ \"$(ip -4 route show table \"$TBL\" 2>/dev/null | wc -l)\" = 0 ] || return 1\n"
            + "  fi\n"
            + "  for c in \"$GATE\" \"$ALLOW\" \"$INCH\"; do"
            + " $V4 -S \"$c\" >/dev/null 2>&1 && return 1; done\n"
            + "  return 0\n}\n";

    /**
     * Launches a previously staged script detached from this app's process tree.
     *
     * <p>OriginOS freezes and then kills this app whenever its own Activity is not the visible
     * foreground one — a foreground service does not count ({@code
     * persist.vivo.support.freeze_fgapp=true}). A plain child process dies with the parent, which
     * is exactly why an armed session used to be cut short mid-transaction. {@code setsid} puts the
     * script in its own session so the work survives the app being frozen or reclaimed; the script
     * itself only needs the kernel, not this process.
     *
     * <p>The launcher returns immediately; the outcome is read afterwards from the result file the
     * script writes. That keeps the caller from blocking on (and being frozen during) the run.
     */
    /** Single submission: after su receives this block, Java need not schedule a second command. */
    static String submit(String scriptPath, String resultPath, String script) {
        return submit(scriptPath, resultPath, script, false);
    }

    static String submit(String scriptPath, String resultPath, String script, boolean tileCallback) {
        String stage = staging(scriptPath, script);
        if (resultPath == null || !resultPath.startsWith(STATE_DIR + "/")
                || !resultPath.substring(STATE_DIR.length() + 1).matches("[A-Za-z0-9_-]+\\.out")) {
            throw new IllegalArgumentException("Invalid result file name");
        }
        String prepare = "set -e\numask 022\nmkdir -p " + STATE_DIR + "\n"
                + "[ ! -L " + STATE_DIR + " ] && [ -d " + STATE_DIR + " ] && [ \"$(stat -c '%u:%a' "
                + STATE_DIR + ")\" = 0:755 ] || exit 1\n"
                + "[ ! -L " + scriptPath + " ] && [ ! -L " + resultPath + " ] || exit 1\n"
                + "umask 077\n" + stage;
        if (!tileCallback) return prepare + detach(scriptPath, resultPath);
        // Signal only after the child exits, including its rollback. The receiver can re-read
        // state but cannot start or stop tethering. Never put broadcast output in the journal.
        return prepare + "rm -f " + resultPath + "\n"
                + "setsid sh -c 'sh \"$1\"; code=$?; "
                + "timeout 8 am broadcast --user 0 --receiver-foreground "
                + "-n com.proxyTether/.session.TileCompletionReceiver "
                + "-a com.proxyTether.action.TILE_TRANSACTION_FINISHED >/dev/null 2>&1; "
                + "exit \"$code\"' vpt " + scriptPath + " > " + resultPath + " 2>&1 < /dev/null &\n"
                + "echo LAUNCHED\n";
    }

    public static String detach(String scriptPath, String resultPath) {
        if (!scriptPath.startsWith(STATE_DIR + "/") || !resultPath.startsWith(STATE_DIR + "/")) {
            throw new IllegalArgumentException("Paths must live in the state directory");
        }
        // set -m is not portable to toybox sh; setsid plus an explicit redirect is sufficient.
        return "rm -f " + resultPath + "\n"
                + "setsid sh " + scriptPath + " > " + resultPath + " 2>&1 < /dev/null &\n"
                + "echo LAUNCHED\n";
    }

    /**
     * Polls the result file written by a detached transaction.
     *
     * <p>Completion is decided by the trailing marker, not by the file existing: the shell creates
     * the output file as soon as the redirection is set up, so a file-existence test reports
     * "ready" while the script has barely started, and the caller then reads a truncated log and
     * concludes the transaction failed even though it was still running.
     */
    public static String poll(String resultPath) {
        if (!resultPath.startsWith(STATE_DIR + "/")) {
            throw new IllegalArgumentException("Result path must live in the state directory");
        }
        return "if [ -f " + resultPath + " ]; then"
                + " if grep -qE '^(VPTOK|VPTFAIL)' " + resultPath + "; then"
                + " echo READY; cat " + resultPath + ";"
                + " elif grep -q '^LAUNCH_FAILED' " + resultPath + "; then"
                + " echo READY; cat " + resultPath + ";"
                + " else echo PENDING; fi;"
                + " else echo PENDING; fi\n";
    }

    /** Wraps a generated script so it can be staged with a heredoc and then executed by path. */
    public static String staging(String path, String script) {
        // A plain prefix test would accept "/data/local/tmp/proxytether/../escape.sh", which the
        // shell resolves outside the state directory. Only a bare file name may follow the prefix.
        if (path == null || !path.startsWith(STATE_DIR + "/")) {
            throw new IllegalArgumentException("Script path must live in the state directory");
        }
        String leaf = path.substring(STATE_DIR.length() + 1);
        if (!leaf.matches("[A-Za-z0-9_.-]{1,32}") || leaf.equals(".") || leaf.equals("..")
                || leaf.contains("..")) {
            throw new IllegalArgumentException("Script name must be a plain file name");
        }
        StringBuilder s = new StringBuilder(script.length() + 256);
        s.append("mkdir -p ").append(STATE_DIR).append('\n');
        s.append("cat > ").append(path).append(" <<'VPTSH'\n");
        s.append(script);
        if (!script.endsWith("\n")) s.append('\n');
        s.append("VPTSH\n");
        s.append("chmod 700 ").append(path).append('\n');
        return s.toString();
    }

    /** Parses the SNAPSHOT line into key=value pairs; other stdout is ignored. */
    public static List<String> snapshotFields(String output) {
        List<String> fields = new ArrayList<String>();
        if (output == null) return fields;
        for (String line : output.split("\\r?\\n")) {
            String text = line.trim();
            if (!text.startsWith("SNAPSHOT ")) continue;
            for (String token : text.substring("SNAPSHOT ".length()).trim().split("\\s+")) {
                if (token.indexOf('=') > 0) fields.add(token);
            }
        }
        return fields;
    }

    /** The failure line a script prints, or null when it succeeded. */
    public static String failure(String output) {
        if (output == null) return "没有输出";
        for (String line : output.split("\\r?\\n")) {
            String text = line.trim();
            if (text.startsWith("VPTFAIL ")) return text.substring("VPTFAIL ".length());
        }
        return null;
    }

    public static boolean ok(String output) {
        if (output == null) return false;
        for (String line : output.split("\\r?\\n")) {
            if (line.trim().equals(OK)) return true;
        }
        return false;
    }

    /* ---- validation: only these shapes may be embedded or compared ---- */

    static String hex12(String value) {
        if (value == null || !value.matches("[a-f0-9]{12}")) throw new IllegalArgumentException("Invalid owner token");
        return value;
    }

    static String iface(String value) {
        if (value == null || !value.matches("[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")) {
            throw new IllegalArgumentException("Invalid interface name");
        }
        return value;
    }

    static String ipv4(String value) {
        if (value == null) throw new IllegalArgumentException("Missing IPv4 literal");
        String[] parts = value.split("\\.", -1);
        if (parts.length != 4) throw new IllegalArgumentException("Invalid IPv4 literal");
        for (String part : parts) {
            if (!part.matches("0|[1-9][0-9]{0,2}")) throw new IllegalArgumentException("Non-canonical IPv4 literal");
            if (Integer.parseInt(part) > 255) throw new IllegalArgumentException("IPv4 octet out of range");
        }
        return value;
    }

    private static int range(int value, int min, int max, String what) {
        if (value < min || value > max) throw new IllegalArgumentException("Out of range: " + what);
        return value;
    }
}