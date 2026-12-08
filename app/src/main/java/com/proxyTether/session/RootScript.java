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
    /** Silent completion channel consumed by the optional SystemUI bridge. */
    static final String SYSTEMUI_RESULT = "com.proxyTether.action.SYSTEMUI_TILE_RESULT";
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
        s.append("phase prepare\n");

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
        // Verify that every reserved namespace is empty; absence of a comment alone does not
        // authorize adopting an existing empty chain. pipefail distinguishes failed listings.
        s.append("set -o pipefail\n");
        s.append("scan() { hits=$(\"$@\" | awk '/pxt4:|PXT4_/ {found=1} END {print found+0}') || die '无法读取防火墙'; [ \"$hits\" = 0 ] || die '已有共享会话在运行；请先核对旧记录'; }\n");
        s.append("scan $V4 -S; scan $V6 -S; scan $V4 -t nat -S\n");
        s.append("policy=$(ip -4 rule show) || die '无法读取策略路由'\nif printf '%s\\n' \"$policy\" | grep -E \"^($PRIO|$TERM):\" >/dev/null; then die '策略优先级已被占用'; fi\n");
        s.append("[ -f \"$SECRETFILE\" ] || die '缺少热点凭据文件'\n");
        s.append("[ ! -e \"$STATEFILE\" ] && [ ! -L \"$STATEFILE\" ] || die '存在未清理的旧共享记录'\n");
        s.append("used=$(ip -4 route show table all | awk -v t=\"$TBL\" '{for(i=1;i<NF;i++)if($i==\"table\" && $(i+1)==t)used=1} END {print used+0}') || die '无法读取路由表'\n[ \"$used\" = 0 ] || die '共享路由表已被占用'\n");
        s.append("set +o pipefail\n");
        if (plan.scope != null) s.append("check_up || die 'Android 普通上游已改变，请重新开启'\n");

        // A failure after the first mutation must not leave a half-built session behind. The
        // rollback is defined here, before anything is touched, and the EXIT trap runs it on any
        // non-zero exit. Rollback itself is best effort: it must never mask the original reason.
        s.append("cleanup_partial() {\n  trap - EXIT\n");
        // No global stop or guessed deletion before the AP and its ifindex have been identified.
        // Once the journal exists it also covers partial installs (a subset of the original plan).
        s.append("  if [ -f \"$STATEFILE\" ]; then\n  (\n")
                .append(StaleSessionCleanup.rollback(plan.token))
                .append("  ) >/dev/null && echo CLEANED_PARTIAL >&2\n  fi\n}\n");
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
        s.append("echo STEP stop-hotspot\nphase stop-start\n");
        s.append("cmd wifi stop-lohs >/dev/null 2>&1 || true\n");
        s.append("cmd wifi stop-softap >/dev/null 2>&1 || true\n");
        s.append("wait_ap_gone || die '热点无法关闭'\n");

        s.append("echo STEP start-hotspot\nphase start-command\nSTARTED_LOCAL=1\n");
        s.append("cmd wifi start-lohs \"$SSID\" \"$SEC\" \"$PASS\" >/dev/null 2>&1 || true\n");
        s.append("phase wait-ap\n");
        s.append("AP=$(wait_ap_up) || die '热点未能就绪'\n");
        if (plan.scope != null) s.append("live=$(tether_section) || die '无法核验隔离热点'; printf '%s\\n' \"$live\" | grep -Fxq \"    $AP - LocalHotspotState - lastError = 0\" || die '热点不是隔离模式'; printf '%s\\n' \"$live\" | grep -Fxq '    Current upstream interface(s): null' || die '系统热点已存在转发上游'\n");
        s.append("APIDX=$(ifindex \"$AP\")\n");
        s.append("[ -n \"$APIDX\" ] || die '接口索引不可用'\n");
        // Record immutable cleanup authority before the first kernel rule or interface change.
        // No empty fields: the legacy readback parser rejects empty key=value tokens.
        s.append("{ echo \"TAG=$TAG\"; echo \"AP=$AP\"; echo \"APIDX=$APIDX\"; echo \"VPN=$VPN\"; echo \"DNS=$DNS\"; echo \"TBL=$TBL\"; echo \"PRIO=$PRIO\"; echo \"TERM=$TERM\";\n");
        if (plan.scope != null) {
            s.append("  echo SPLIT=1; echo \"UP_ID=$UP_ID\"; echo VPN_PREFIXES=").append(String.join(",", plan.scope.vpn)).append('\n');
            if (!plan.scope.direct.isEmpty()) {
                s.append("  echo DIRECT_PREFIXES=").append(String.join(",", plan.scope.direct)).append("; echo \"UP_IFACE=$UP\"\n");
                if (plan.physical.gateway != null) s.append("  echo \"UP_GATEWAY=$UP_GW\"\n");
            }
        }
        s.append("} > \"$STATEFILE\" || die '无法记录共享归属'\nchmod 644 \"$STATEFILE\" || die '无法公开只读记录'\n");

        s.append("ADDR=$(ip -4 -o addr show dev \"$AP\" 2>/dev/null | awk '{print $4}' | head -1)\n");
        s.append("[ -n \"$ADDR\" ] || die '下游没有 IPv4 地址'\n");
        s.append("APIP=${ADDR%/*}\nPREFIX=${ADDR#*/}\n");
        s.append("SUBNET=$(mask \"$APIP\" \"$PREFIX\")\n");

        // Rule tokens are serialized without quoting in the restore format. Validate the only
        // values not obtained from the already validated plan or fixed literals.
        s.append("printf '%s\\n' \"$AP\" | grep -Eq '^[A-Za-z0-9_.-]{1,15}$' || die '热点接口名无效'\n");
        s.append("printf '%s\\n' \"$APIP\" | grep -Eq '^[0-9]+(\\.[0-9]+){3}$' || die '热点 IPv4 地址无效'\n");
        s.append("printf '%s\\n' \"$PREFIX\" | grep -Eq '^[0-9]{1,2}$' || die '热点 IPv4 前缀无效'\n");
        s.append("echo \"SUBNET=$SUBNET\" >> \"$STATEFILE\" || die '无法记录下游网段'\n");

        // No global prefix on the downstream means no client can be addressed over IPv6 at all.
        s.append("echo STEP disable-downstream-ipv6\nphase install\n");
        s.append("echo 1 > \"/proc/sys/net/ipv6/conf/$AP/disable_ipv6\" || die '无法关闭下游 IPv6'\n");
        s.append("[ \"$(cat \"/proc/sys/net/ipv6/conf/$AP/disable_ipv6\")\" = 1 ] || die 'IPv6 关闭未生效'\n");
        s.append("if ip -6 -o addr show dev \"$AP\" 2>/dev/null | grep -q 'scope global'; then\n");
        s.append("  die '下游仍存在全局 IPv6 地址'\nfi\n");

        s.append("echo STEP closed-gate\nphase firewall-closed-v4\n");
        s.append("closed_v4() {\n");
        s.append("  fw_rule -N \"$GATE\" || die '拦截链已存在'\n");
        s.append("  fw_rule -A \"$GATE\" -m comment --comment \"$TAG\" -j DROP || die '拦截规则写入失败'\n");
        s.append("  fw_rule -I FORWARD 1 -i \"$AP\" -m comment --comment \"$TAG\" -j \"$GATE\" || die '入向挂钩失败'\n");
        s.append("  fw_rule -I FORWARD 1 -o \"$AP\" -m comment --comment \"$TAG\" -j \"$GATE\" || die '出向挂钩失败'\n");
        s.append("  echo STEP input-isolation >&2\n");
        s.append("  fw_rule -N \"$INCH\" || die '隔离链已存在'\n");
        s.append("  fw_rule -A \"$INCH\" -p udp -m udp --sport 68 --dport 67 -m comment --comment \"$TAG\" -j ACCEPT || die 'DHCP 放行失败'\n");
        s.append("  fw_rule -A \"$INCH\" -m comment --comment \"$TAG\" -j DROP || die '隔离规则写入失败'\n");
        s.append("  fw_rule -I INPUT 1 -i \"$AP\" -m comment --comment \"$TAG\" -j \"$INCH\" || die '输入挂钩失败'\n");
        s.append("}\nfw_stage iptables-restore iptables filter closed_v4 || die '无法建立关闭闸门和下游隔离'\n");

        s.append("echo STEP ipv6-guards\nphase firewall-v6\n");
        s.append("ipv6_guards() {\n");
        s.append("  fw_rule -I OUTPUT 1 -o \"$AP\" -m comment --comment \"$TAG\" -j DROP || die 'IPv6 出向拦截失败'\n");
        s.append("  fw_rule -I INPUT 1 -i \"$AP\" -m comment --comment \"$TAG\" -j DROP || die 'IPv6 入向拦截失败'\n");
        s.append("  fw_rule -I FORWARD 1 -i \"$AP\" -m comment --comment \"$TAG\" -j DROP || die 'IPv6 转发拦截失败'\n");
        s.append("  fw_rule -I FORWARD 1 -o \"$AP\" -m comment --comment \"$TAG\" -j DROP || die 'IPv6 回程拦截失败'\n");
        s.append("}\nfw_stage ip6tables-restore ip6tables filter ipv6_guards || die '无法建立 IPv6 防护'\n");

        s.append("echo STEP policy-route\nphase policy-route\n");
        s.append("ip -4 rule add priority \"$PRIO\" iif \"$AP\" lookup \"$TBL\" || die '策略路由失败'\n");
        if (plan.scope == null) s.append("ip -4 route add table \"$TBL\" default dev \"$VPN\" proto static scope link || die '隧道路由失败'\n");
        else {
            s.append("[ \"$(ifindex \"$VPN\")\" = \"$VPNIDX\" ] && check_up || die 'VPN 或普通上游接口已改变'\n");
            s.append(SplitIpv4Rules.ARM_ROUTES);
        }
        s.append("ip -4 rule add priority \"$TERM\" iif \"$AP\" unreachable || die '兜底策略失败'\n");

        s.append("echo STEP tunnel-path\nphase firewall-allow\n");
        s.append("allow_v4() {\n");
        s.append("  fw_rule -N \"$ALLOW\" || die '放行链已存在'\n");
        if (plan.scope == null) {
            s.append("  fw_rule -A \"$ALLOW\" -s \"$SUBNET\" -i \"$AP\" -o \"$VPN\" -m comment --comment \"$TAG\" -j ACCEPT || die '出向放行失败'\n");
            s.append("  fw_rule -A \"$ALLOW\" -d \"$SUBNET\" -i \"$VPN\" -o \"$AP\" -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment \"$TAG\" -j ACCEPT || die '回程放行失败'\n");
        } else s.append(SplitIpv4Rules.FILTER);
        s.append("  fw_rule -A \"$ALLOW\" -m comment --comment \"$TAG\" -j DROP || die '放行链兜底失败'\n");
        s.append("}\nfw_stage iptables-restore iptables filter allow_v4 || die '无法建立放行链'\n");

        s.append("phase firewall-nat\n");
        s.append("nat_v4() {\n");
        s.append("  fw_rule -A POSTROUTING -s \"$SUBNET\" -o \"$VPN\" -m comment --comment \"$TAG\" -j MASQUERADE || die '地址转换失败'\n");
        s.append("  for P in udp tcp; do\n");
        s.append("    fw_rule -A PREROUTING -s \"$SUBNET\" -d \"$APIP\" -i \"$AP\" -p $P -m $P --dport 53 ")
                .append("-m comment --comment \"$TAG\" -j DNAT --to-destination \"$DNS\" || die 'DNS 重定向失败'\n");
        s.append("  done\n");
        if (plan.scope != null) s.append(SplitIpv4Rules.DIRECT_NAT);
        s.append("}\nfw_stage iptables-restore iptables nat nat_v4 || die '无法建立 NAT 规则'\n");
        s.append("echo STEP verify\nphase verify\n");
        s.append("verify_armed || die '读回校验失败'\n");
        if (plan.scope != null) s.append(SplitIpv4Rules.DIGESTS);

        // The early journal remains usable if the final digest append fails.
        if (plan.scope != null) s.append("{ echo \"FIB_HASH=$FIB_HASH\"; echo \"ALLOW_HASH=$ALLOW_HASH\"; echo \"NAT_HASH=$NAT_HASH\"; } >> \"$STATEFILE\" || die '无法写入核验摘要'\n");

        // Opening the gate is the single activation step, and it happens last.
        if (plan.scope != null) s.append("[ \"$(ifindex \"$VPN\")\" = \"$VPNIDX\" ] && check_up || die '放行前网络已改变'\n");
        s.append("echo STEP open-gate\nphase open-gate\n");
        s.append("$V4 -R \"$GATE\" 1 -m comment --comment \"$TAG\" -j \"$ALLOW\" || die '放行链替换失败'\n");
        s.append("verify_open || die '放行校验失败'\n");
        s.append("rm -f \"$SECRETFILE\"\n");
        // Success disarms the rollback: everything must stay installed.
        s.append("trap - EXIT\n");

        s.append("phase committed\n");
        s.append("echo \"SNAPSHOT TAG=$TAG AP=$AP APIDX=$APIDX APIP=$APIP SUBNET=$SUBNET VPN=$VPN DNS=$DNS TBL=$TBL\"\n");
        s.append("echo ").append(OK).append('\n');
        return s.toString();
    }

    /** Retire only a journal-proven owner. The on-device script verifies absence before VPTOK. */
    public static String retire() { return StaleSessionCleanup.retire(null); }

    static String retire(String ownerToken) { return StaleSessionCleanup.retire(hex12(ownerToken)); }

    /** Shared shell helpers. No external dependencies beyond toybox. */
    private static final String HELPERS =
            "die() { echo \"VPTFAIL $1\" >&2; exit 1; }\n"
            + "ifindex() { ip -o link show dev \"$1\" 2>/dev/null | sed -n 's/^\\([0-9][0-9]*\\): .*/\\1/p' | head -1; }\n"
            + "mask() { echo \"$1\" | awk -F. -v p=\"$2\" '{ printf \"%s.%s.%s.0/%s\", $1, $2, $3, p }'; }\n"
            // Field-based parsing on purpose: toybox sed silently fails to match GNU-style
            // alternation "\\(A\\|B\\)" (it returns success with no output), which previously made
            // this helper return an empty list and every hotspot wait time out.
            // Stream the dump: a whole tethering dump as one printf argument exceeds ARG_MAX.
            + "tether_section() { dumpsys -t 4 tethering 2>/dev/null | awk '/^  Tether state:$/ {s++; live=1} /^  Hardware offload:$/ && live {e++; live=0; print; next} live {print} END {if(s!=1 || e!=1) exit 1}'; }\n"
            + "hosts_up() { tether_section | awk '$2 == \"-\" && ($3 == \"TetheredState\" || $3 == \"LocalHotspotState\")"
            + " && $4 == \"-\" && $5 == \"lastError\" { print $1 }'; }\n"
            + "phase() { read -r t rest < /proc/uptime && printf 'TIMING %s %s\\n' \"$1\" \"$t\"; }\n"
            + "wait_tick() { if [ \"$1\" -lt 8 ]; then sleep 0.25; else sleep 1; fi; }\n"
            + "wait_ap_gone() { i=0; while [ $i -lt 51 ]; do"
            + " h=$(hosts_up) || return 1; if [ -z \"$h\" ]; then return 0; fi; wait_tick \"$i\"; i=$((i+1)); done; return 1; }\n"
            + "wait_ap_up() { i=0; while [ $i -lt 66 ]; do"
            + " candidates=$(hosts_up) || return 1; for c in $candidates; do"
            + " if ip -o link show dev \"$c\" 2>/dev/null | grep -q '<[^>]*UP'"
            + " && ip -4 -o addr show dev \"$c\" 2>/dev/null | grep -q ' inet '; then echo \"$c\"; return 0; fi; done;"
            + " wait_tick \"$i\"; i=$((i+1)); done; return 1; }\n"
            // One table and one COMMIT per stage. Use -N (not a colon declaration) so an
            // unexpected existing chain fails instead of being emptied, even with --noflush.
            + "fw_rule() { if [ \"$fw_mode\" = batch ]; then echo \"$*\"; else \"$fw_tool\" -w 2 -t \"$fw_table\" \"$@\"; fi; }\n"
            + "fw_stage() {\n"
            + "  fw_restore=$1; fw_tool=$2; fw_table=$3; fw_generate=$4\n"
            + "  if ! command -v \"$fw_restore\" >/dev/null 2>&1; then fw_mode=single; \"$fw_generate\"; return $?; fi\n"
            + "  fw_mode=batch\n"
            + "  fw_payload=$(printf '*%s\\n' \"$fw_table\" && \"$fw_generate\" && printf '%s' COMMIT) || return 1\n"
            // Do not replay a failed write: a nonzero exit doesn't prove nothing was changed.
            + "  printf '%s\\n' \"$fw_payload\" | \"$fw_restore\" --noflush -w 2\n"
            + "}\n"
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
            ;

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
        String prepare = prepareSubmission(scriptPath, resultPath, script);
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

    private static String prepareSubmission(String scriptPath, String resultPath, String script) {
        return prepareSubmission(scriptPath, resultPath, script, false);
    }

    private static String prepareSubmission(String scriptPath, String resultPath, String script, boolean tracked) {
        String stage = staging(scriptPath, script);
        if (resultPath == null || !resultPath.startsWith(STATE_DIR + "/")
                || !resultPath.substring(STATE_DIR.length() + 1).matches("[A-Za-z0-9_-]+\\.out")) {
            throw new IllegalArgumentException("Invalid result file name");
        }
        return "set -e\numask 022\nmkdir -p " + STATE_DIR + "\n"
                + "[ ! -L " + STATE_DIR + " ] && [ -d " + STATE_DIR + " ] && [ \"$(stat -c '%u:%a' "
                + STATE_DIR + ")\" = 0:755 ] || exit 1\n"
                + "[ ! -L " + scriptPath + " ] && [ ! -L " + resultPath + " ] || exit 1\n"
                + "umask 077\n" + (tracked ? submissionLock() : "") + stage;
    }

    /** Hold separately from the kernel lock so a new submit cannot truncate a live result. */
    private static String submissionLock() {
        return "submit_lock=" + STATE_DIR + "/.submitlock\n"
                + "[ ! -L \"$submit_lock\" ] || exit 1\n"
                + "if [ -e \"$submit_lock\" ]; then [ -f \"$submit_lock\" ] && "
                + "[ \"$(stat -c '%u:%a' \"$submit_lock\")\" = 0:600 ] || exit 1; fi\n"
                + "exec 8>>\"$submit_lock\"\n"
                + "flock -xn 0 <&8 || { echo BUSY; exit 1; }\n";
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
     * Return from the detached child only after its EXIT traps and root lock release.
     * Keep completion out of .out so SessionReadback can still verify its final SNAPSHOT/VPTOK.
     */
    static String submitTracked(String scriptPath, String resultPath, String script, boolean tileCallback,
                                String operationId) {
        return submitTracked(scriptPath, resultPath, script, tileCallback, operationId, 0L, tileCallback);
    }

    static String submitTracked(String scriptPath, String resultPath, String script, boolean tileCallback,
                                String operationId, long submitByMs) {
        return submitTracked(scriptPath, resultPath, script, tileCallback, operationId, submitByMs, tileCallback);
    }

    static String submitTracked(String scriptPath, String resultPath, String script, boolean tileCallback,
                                String operationId, long submitByMs, boolean bridgeSettings) {
        if (submitByMs < 0 || (!tileCallback && submitByMs != 0)) {
            throw new IllegalArgumentException("Invalid tile submission deadline");
        }
        String marker = completionMarker(resultPath, operationId);
        String tmp = marker + "." + operationId;
        String launched = prepareSubmission(scriptPath, resultPath, script, true);
        // Publish generic, fixed text only: never pass the contents of a device log to cmd.
        String success = ARM_RESULT.equals(resultPath) ? "msg=\"代理共享已开启\""
                : "if grep -Fxq \"VPTTILE ordinary\" \"$5\"; then msg=\"普通热点已开启\"; "
                + "elif grep -Fxq \"VPTTILE off\" \"$5\"; then msg=\"热点已关闭\"; "
                + "else msg=\"结果待核实，请查看磁贴或应用\"; fi";
        boolean shareOperation = ARM_RESULT.equals(resultPath) || RETIRE_RESULT.equals(resultPath);
        String target = ARM_RESULT.equals(resultPath) ? "open" : "close";
        String beginNotice = bridgeSettings && shareOperation
                ? "am broadcast --async --user 0 --receiver-foreground -p com.android.systemui "
                + "-a " + SYSTEMUI_START + " --es ticket \"pxt:$2\" --es target " + target + " >/dev/null 2>&1\n" : "";
        String completionNotice = bridgeSettings && shareOperation
                ? "\nif [ \"$recorded\" = 1 ]; then\n"
                + "  if [ \"$code\" = 0 ] && grep -Fxq VPTOK \"$5\"; then " + success
                + "; elif [ \"$code\" = 124 ] && grep -Fxq VPTEXPIRED \"$5\"; then msg=\"切换未提交，已超时\";"
                + " elif grep -q \"^VPTFAIL \" \"$5\"; then msg=\"切换未完成，请查看磁贴或应用\";"
                + " else msg=\"结果待核实，请查看磁贴或应用\"; fi\n"
                + "  timeout 2 am broadcast --async --user 0 --receiver-foreground -p com.android.systemui "
                + "-a " + SYSTEMUI_RESULT + " --es ticket \"pxt:$2\" --es result \"$msg\" >/dev/null 2>&1\n"
                + "fi" : "";
        String callback = tileCallback ? "\ntimeout 8 am broadcast --user 0 --receiver-foreground "
                + "-n com.proxyTether/.session.TileCompletionReceiver "
                + "-a com.proxyTether.action.TILE_TRANSACTION_FINISHED >/dev/null 2>&1" : "";
        // elapsedRealtime and /proc/uptime are boot-relative and include suspend. Check in
        // the detached process too: Java can freeze between checking and launching su.
        // /proc/uptime is truncated to centiseconds; round the deadline down, never up.
        String run = submitByMs == 0 ? "sh \"$1\" 8>&-; code=$?\n"
                : "now=\n"
                + "if read -r uptime idle < /proc/uptime; then\n"
                + "  sec=${uptime%.*}; frac=${uptime#*.}\n"
                + "  case \"$frac\" in [0-9]) frac=${frac}0;; esac\n"
                + "  case \"$sec$frac\" in \"\"|*[!0-9]*) now=;; *) now=$((sec*100+${frac#0}));; esac\n"
                + "fi\n"
                + "if [ -n \"$now\" ] && [ \"$now\" -lt " + (submitByMs / 10L) + " ]; then sh \"$1\" 8>&-; code=$?;"
                + " else echo VPTEXPIRED; code=124; fi\n";
        return launched + "rm -f " + resultPath + " " + marker + "\n" + beginNotice
                + "setsid sh -c '" + run
                + "recorded=0\n"
                + "if printf \"%s %s\\n\" \"$2\" \"$code\" > \"$3\" && mv -f \"$3\" \"$4\"; then recorded=1; fi\n"
                + completionNotice + "\nexec 8>&-"
                + callback + "\nexit \"$code\"' vpt " + scriptPath + " " + operationId + " " + tmp + " " + marker + " " + resultPath
                + " > " + resultPath + " 2>&1 < /dev/null &\necho LAUNCHED\n";
    }

    static final String SYSTEMUI_START = "com.proxyTether.action.SYSTEMUI_TILE_START";

    /** Silent completion for a stop that did not go through {@link #submitTracked}. */
    static String silentResult(String operationId, String message) {
        if (operationId == null || !operationId.matches("[a-f0-9]{32}") || message == null) return "";
        String text = message.replace("'", "").replace("\n", " ");
        return "timeout 2 am broadcast --async --user 0 --receiver-foreground -p com.android.systemui "
                + "-a " + SYSTEMUI_RESULT + " --es ticket 'pxt:" + operationId + "'"
                + " --es result '" + text + "' >/dev/null 2>&1 || true\n";
    }

    /** A read-only, bounded waiter; one su call, not a fresh su process on every poll. */
    static String awaitCompletion(String resultPath, String operationId) {
        String marker = completionMarker(resultPath, operationId);
        return "timeout 150 sh -c 'i=0; while :; do\n"
                + "  if [ -f \"$1\" ] && read -r token code extra < \"$1\" "
                + "&& [ \"$token\" = \"$2\" ] && [ -z \"$extra\" ]; then\n"
                + "    case \"$code\" in \"\"|*[!0-9]*) exit 125;; esac\n"
                + "    printf \"READY %s\\n\" \"$code\"; cat \"$3\"; exit $?\n"
                + "  fi\n"
                + "  if [ \"$i\" -lt 20 ]; then sleep 0.25; i=$((i+1)); else sleep 1; fi\n"
                + "done' vpt " + marker + " " + operationId + " " + resultPath + "\n";
    }

    /** Single nonblocking receipt read for the tile, independent of the owner's waiter. */
    static String readCompletion(String resultPath, String operationId) {
        String marker = completionMarker(resultPath, operationId);
        return "m=" + marker + "; [ -f \"$m\" ] && read -r token code extra < \"$m\" "
                + "&& [ \"$token\" = " + operationId + " ] && [ -z \"$extra\" ] || exit 1\n"
                + "case \"$code\" in \"\"|*[!0-9]*) exit 1;; esac\n"
                + "printf 'READY %s\\n' \"$code\"; cat " + resultPath + " || exit 1\n"
                + "[ \"$(cat \"$m\")\" = \"$token $code\" ]\n";
    }

    private static String completionMarker(String resultPath, String operationId) {
        if (resultPath == null || !resultPath.startsWith(STATE_DIR + "/")
                || !resultPath.substring(STATE_DIR.length() + 1).matches("[A-Za-z0-9_-]+\\.out")
                || operationId == null || !operationId.matches("[a-f0-9]{32}")) {
            throw new IllegalArgumentException("Invalid transaction receipt");
        }
        return resultPath + ".done";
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