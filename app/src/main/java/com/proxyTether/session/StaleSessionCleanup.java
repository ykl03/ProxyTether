package com.proxyTether.session;

/** One locked, verified shutdown path for normal retirement, rollback and manual rescue. */
final class StaleSessionCleanup {
    private StaleSessionCleanup() { }

    private static String lines(String... rows) { return String.join("\n", rows) + "\n"; }

    static String script() { return build(null, false, false); }

    static String retire(String token) { return build(token, true, false); }

    /** Already holds the arm transaction's lock. Never adopt another journal during rollback. */
    static String rollback(String token) { return build(token, true, true); }

    private static String build(String token, boolean retire, boolean rollback) {
        return "#!/system/bin/sh\nset -u\nset -f\n"
                + "J=" + RootScript.STATE_FILE + "\nA=" + RootScript.ARM_RESULT + "\n"
                + "expected=" + (token == null ? "" : "pxt4:" + RootScript.hex12(token)) + "\n"
                + "die() { echo \"VPTFAIL $1\" >&2; exit 1; }\n"
                + "[ \"$(id -u)\" = 0 ] || die '清理需要 root 授权'\n"
                + (rollback ? "" : RootScript.operationLock())
                + "tmp=$(mktemp -d " + RootScript.STATE_DIR + "/cleanup.XXXXXX) || die '无法创建诊断目录'\n"
                + SNAPSHOT + HOTSPOT + READ_OWNER + PREFLIGHT + REMOVE
                + "snapshot\nread_hotspot\n"
                + "if [ ! -e \"$J\" ] && [ ! -L \"$J\" ]; then clean && [ \"$mode\" != local ] || die '无记录但仍有残留，归属不明，已保留诊断'; "
                + (retire ? "echo VPTTILE $mode; echo VPTOK" : "echo NOTHING") + "; exit 0; fi\n"
                + "read_owner\npreflight\n"
                + (retire ? STOP : "[ \"$mode\" != local ] || die '隔离热点仍在运行，请先关闭共享后再清理'\n"
                        + "archive=\"$J.retired-${tag#pxt4:}\"\n"
                        + "[ ! -e \"$archive\" ] && [ ! -L \"$archive\" ] || die '同名归档已存在，未覆盖'\n")
                + "read_hotspot\n[ \"$mode\" != local ] && same_owner || die '热点或记录已改变，保留保护规则'\n"
                + "echo STEP remove-owned\nbatch=1\nremove_owned || :\necho STEP verify-clean\nsnapshot\n"
                + (retire && !rollback ? RESCUE : "")
                + "clean || die '清理后仍有共享残留，保留记录供核对'\n"
                + "read_hotspot\n[ \"$mode\" != local ] || die '热点重新出现，保留记录'\n"
                + "same_owner || die '清理期间记录已改变，未移除'\n"
                + (retire ? "rm -- \"$J\" || die '未能移除旧记录'\n[ ! -e \"$J\" ] && [ ! -L \"$J\" ] || die '旧记录仍存在'\necho VPTTILE $mode\necho VPTOK\n"
                        : "mv \"$J\" \"$archive\" || die '归档记录失败'\necho ARCHIVED\n");
    }
    private static final String SNAPSHOT = lines(
            "trap 'rm -f \"$tmp/f4\" \"$tmp/f6\" \"$tmp/nat\" \"$tmp/policy\" \"$tmp/fib\" \"$tmp/raw\" \"$tmp/routes\" \"$tmp/authorized\" \"$tmp/tether\" \"$tmp/live\" \"$tmp/journal\" \"$tmp/f4.owned\" \"$tmp/f6.owned\" \"$tmp/nat.owned\" \"$tmp/batch\"; rmdir \"$tmp\" 2>/dev/null' EXIT",
            "snapshot() {",
            "  iptables -w 2 -S > \"$tmp/f4\" || die '无法读取 IPv4 防火墙'",
            "  ip6tables -w 2 -S > \"$tmp/f6\" || die '无法读取 IPv6 防火墙'",
            "  iptables -w 2 -t nat -S > \"$tmp/nat\" || die '无法读取 NAT 防火墙'",
            "  ip -4 rule show > \"$tmp/policy\" || die '无法读取策略路由'",
            "  ip -4 route show table all > \"$tmp/fib\" || die '无法读取路由表'",
            "  awk '/ table 18399( |$)/ {$1=$1;print}' \"$tmp/fib\" > \"$tmp/routes\" || die '无法读取私有表'",
            "}",
            "clean() {",
            "  ! grep -Eq 'pxt4:|PXT4_' \"$tmp/f4\" \"$tmp/f6\" \"$tmp/nat\" && ! grep -Eq '^(17690|17691):' \"$tmp/policy\" && [ ! -s \"$tmp/routes\" ]",
            "}");
    private static final String HOTSPOT = lines(
            "read_hotspot() {",
            "  dumpsys -t 4 tethering > \"$tmp/tether\" || die '无法读取热点状态'",
            "  sed -n '/^  Tether state:/,/^  Hardware offload:/p' \"$tmp/tether\" > \"$tmp/live\" || die '无法读取热点状态'",
            "  mode=$(awk '/^  Hardware offload:$/ {end++} /^  Tether state:$/ {start++} / - |LocalHotspotState|TetheredState/ {if ($0 ~ /^    [A-Za-z0-9_.-]+ - LocalHotspotState - lastError = 0$/) {local++; name=$1} else if ($0 ~ /^    (wlan[0-9]+|ap_br_[A-Za-z0-9_.-]+|softap[A-Za-z0-9_.-]*) - TetheredState - lastError = 0$/) ordinary++; else if ($0 !~ /^    [A-Za-z0-9_.-]+ - AvailableState - lastError = 0$/) bad=1} END {if(start!=1 || end!=1 || bad || local+ordinary>1) exit 1; print (local ? \"local \" name : ordinary ? \"ordinary\" : \"off\")}' \"$tmp/live\") || die '存在其他热点或状态不明，未切换或撤销'",
            "  live_ap=${mode#* }; mode=${mode%% *}",
            "}");
    private static final String READ_OWNER = lines(
            "safe_file() { [ ! -L \"$1\" ] && [ -f \"$1\" ] && { case \"$(stat -c '%u:%a' \"$1\")\" in 0:600|0:644) true;; *) false;; esac; }; }",
            "same_owner() { safe_file \"$J\" && cmp -s \"$tmp/journal\" \"$J\"; }",
            "field() { sed -n \"s/^$1=//p\" \"$tmp/journal\"; }",
            "read_owner() {",
            "  safe_file \"$J\" && cp \"$J\" \"$tmp/journal\" || die '无法确认记录归属'",
            "  awk -F= 'NF!=2 || $1 !~ /^[A-Z_0-9]+$/ || seen[$1]++ {exit 1}' \"$tmp/journal\" || die '记录字段异常'",
            "  tag=$(field TAG); ap=$(field AP); vpn=$(field VPN); split=$(field SPLIT)",
            "  printf '%s\\n' \"$tag\" | grep -Eq '^pxt4:[a-f0-9]{12}$' || die '记录标签异常'",
            "  [ -z \"$expected\" ] || [ \"$tag\" = \"$expected\" ] || die '记录归属已改变，未清理'",
            "  for i in \"$ap\" \"$vpn\"; do printf '%s\\n' \"$i\" | grep -Eq '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$' || die '记录接口名异常'; done",
            "  [ \"$ap\" != \"$vpn\" ] && [ \"$(field TBL)\" = 18399 ] && [ \"$(field PRIO)\" = 17690 ] && [ \"$(field TERM)\" = 17691 ] || die '记录保留资源不匹配'",
            "  case \"$split\" in ''|1) ;; *) die '记录模式异常';; esac",
            "}");
    private static final String STOP = lines(
            "echo STEP stop-hotspot",
            "read_hotspot",
            "stopped_index=",
            "if [ \"$mode\" = local ]; then",
            "  [ \"$live_ap\" = \"$ap\" ] || die '存在其他热点，未关闭'",
            "  idx=$(field APIDX)",
            "  if [ -z \"$idx\" ]; then",
            "    safe_file \"$A\" && [ \"$(tail -1 \"$A\")\" = VPTOK ] || die '无法确认原热点标识'",
            "    idx=$(tail -2 \"$A\" | awk -v t=\"TAG=$tag\" -v a=\"AP=$ap\" '$1==\"SNAPSHOT\" {for(i=2;i<=NF;i++){if($i==t)tag++; if($i==a)ap++; if($i~/^APIDX=[1-9][0-9]*$/){idx=substr($i,7); n++}}} END {if(tag==1 && ap==1 && n==1)print idx}')",
            "  fi",
            "  printf '%s\\n' \"$idx\" | grep -Eq '^[1-9][0-9]*$' && [ \"$(cat /sys/class/net/\"$ap\"/ifindex)\" = \"$idx\" ] || die '热点接口已替换，未关闭'",
            "  same_owner || die '记录已改变，未关闭热点'",
            "  cmd wifi stop-lohs >/dev/null 2>&1 || die '关闭隔离热点失败'",
            "  stopped_index=$idx",
            "  i=0; while [ \"$mode\" = local ] && [ $i -lt 45 ]; do sleep 1; read_hotspot; i=$((i+1)); done",
            "  [ \"$mode\" != local ] || die '热点未关闭，暂不撤销规则'",
            "elif [ \"$mode\" = ordinary ]; then echo 'VPTNOTE ordinary hotspot is live; keeping it'",
            "else echo 'VPTNOTE ap already gone; removing rules only'; fi",
            "# Only the surviving interface instance we disabled can have its switch restored.",
            "if [ -n \"$stopped_index\" ] && [ \"$mode\" = off ] && [ \"$(cat /sys/class/net/\"$ap\"/ifindex 2>/dev/null)\" = \"$stopped_index\" ]; then",
            "  echo 0 > \"/proc/sys/net/ipv6/conf/$ap/disable_ipv6\" || die '无法恢复原接口 IPv6'",
            "fi");
    private static final String PREFLIGHT = lines(
            "preflight() {",
            "  same_owner || die '记录归属已改变，未清理'",
            "  for f in f4 f6 nat; do",
            "    awk -v f=\"$f\" -v tag=\"$tag\" '/pxt4:|PXT4_/ {if(f==\"f4\" && $0 ~ /^-N PXT4_(A4|G4|I4)$/) next; ch=$2; n=0; for(i=1;i<NF;i++) if($i==\"--comment\"){v=$(i+1);gsub(/\"/,\"\",v); if(v==tag)n++} if($1!=\"-A\" || n!=1 || $0 !~ /^[-A-Za-z0-9 _.,:\\/\\\"]+$/) exit 1; if(f==\"f4\" && ch!~/^(FORWARD|INPUT|PXT4_(A4|G4|I4))$/ || f==\"f6\" && ch!~/^(INPUT|OUTPUT|FORWARD)$/ || f==\"nat\" && ch!~/^(PRE|POST)ROUTING$/) exit 1; gsub(/\"/,\"\"); print}' \"$tmp/$f\" > \"$tmp/$f.owned\" || die '存在其他会话标签或未知规则，未执行清理'",
            "  done",
            "  awk -v ap=\"$ap\" '/^(17690|17691):/ {gsub(/\\[detached\\]/,\"\"); $1=$1; if($0!=\"17690: from all iif \"ap\" lookup 18399\" && $0!=\"17691: from all iif \"ap\" unreachable\" && $0!=\"17691: from all iif \"ap\" unreachable proto unspec\" && $0!=\"17691: from all iif \"ap\" lookup unspec unreachable\")exit 1}' \"$tmp/policy\" || die '保留优先级被其他策略占用，未清理'",
            "  if [ ! -s \"$tmp/routes\" ]; then return 0; fi",
            "  if [ -f \"$tmp/authorized\" ]; then",
            "    awk 'NR==FNR {ok[$0]=1;next} !($0 in ok){exit 1}' \"$tmp/authorized\" \"$tmp/routes\" || die '私有表在清理期间已改变'",
            "  elif [ \"$split\" != 1 ]; then",
            "    [ \"$(cat \"$tmp/routes\")\" = \"default dev $vpn table 18399 proto static scope link\" ] || die '旧表含未知路由，未清理'",
            "  else",
            "    scope=$(field VPN_PREFIXES)",
            "    if [ -n \"$scope\" ]; then",
            "      awk -v vs=\",$scope,\" -v ds=\",$(field DIRECT_PREFIXES),\" -v vpn=\"$vpn\" -v up=\"$(field UP_IFACE)\" -v gw=\"$(field UP_GATEWAY)\" '{p=$1; if(p==\"default\")p=\"0.0.0.0/0\"; else if(index(p,\"/\")==0)p=p\"/32\"; if(index(vs,\",\"p\",\"))want=$1\" dev \"vpn\" table 18399 proto 99 scope link\"; else if(index(ds,\",\"p\",\"))want=(gw==\"\" ? $1\" dev \"up\" table 18399 proto 99 scope link\" : $1\" via \"gw\" dev \"up\" table 18399 proto 99 onlink\"); else exit 1; if($0!=want && $0!=want\" linkdown\")exit 1}' \"$tmp/routes\" || die '分流路由与记录不符，未清理'",
            "    else",
            "      # Old committed journals had only a digest. Never infer ownership from proto 99 alone.",
            "      want=$(field FIB_HASH); ip -4 route show table 18399 > \"$tmp/raw\" || die '无法读取旧分流路由'; got=$(LC_ALL=C sort \"$tmp/raw\" | sha256sum | awk '{print $1}')",
            "      if [ \"$got\" != \"$want\" ]; then got=$(sed 's/ linkdown *$//' \"$tmp/raw\" | LC_ALL=C sort | sha256sum | awk '{print $1}'); fi",
            "      [ -n \"$want\" ] && [ \"$got\" = \"$want\" ] || die '旧分流路由归属不明，未清理'",
            "    fi",
            "  fi",
            "  cp \"$tmp/routes\" \"$tmp/authorized\" || die '无法保留路由验证结果'",
            "}");
    private static final String REMOVE = lines(
            "delete_tagged() {",
            "  [ -s \"$file\" ] || return 0",
            "  if [ \"$batch\" = 1 ] && command -v \"$tool-restore\" >/dev/null 2>&1; then",
            "    if ! { printf '*%s\\n' \"$table\"; sed 's/^-A /-D /' \"$file\" && printf '%s\\n' COMMIT; } > \"$tmp/batch\"; then return 1; fi",
            "    \"$tool-restore\" --noflush -w 2 < \"$tmp/batch\"; return $?",
            "  fi",
            "  while IFS= read -r line; do",
            "    set -- $line; shift; ch=$1; shift",
            "    \"$tool\" -w 2 -t \"$table\" -D \"$ch\" \"$@\" || return 1",
            "  done < \"$file\"",
            "}",
            "remove_owned() {",
            "  for f in f4 f6 nat; do",
            "    tool=iptables; table=filter; file=\"$tmp/$f.owned\"; [ \"$f\" = f6 ] && tool=ip6tables; [ \"$f\" = nat ] && table=nat",
            "    delete_tagged || return 1",
            "  done",
            "  for ch in PXT4_G4 PXT4_A4 PXT4_I4; do",
            "    grep -Fxq -- \"-N $ch\" \"$tmp/f4\" || continue",
            "    iptables -w 2 -X \"$ch\" || return 1",
            "  done",
            "  while IFS= read -r line; do",
            "    case \"$line\" in 17690:*) ip -4 rule del priority 17690 iif \"$ap\" lookup 18399 || return 1;; 17691:*) ip -4 rule del priority 17691 iif \"$ap\" unreachable || return 1;; esac",
            "  done < \"$tmp/policy\"",
            "  if [ \"$batch\" = 1 ] && [ -s \"$tmp/routes\" ] && printf '%s\\n' 'link show dev lo' | ip -4 -batch - >/dev/null 2>&1; then",
            "    sed -e 's/ linkdown$//' -e 's/^/route del /' \"$tmp/routes\" | ip -4 -batch -; return $?",
            "  fi",
            "  while IFS= read -r line; do",
            "    # Kernel output was matched against the plan/digest; use the exact nexthop, not just prefix.",
            "    line=${line% linkdown}; set -- $line; ip -4 route del \"$@\" || return 1",
            "  done < \"$tmp/routes\"",
            "}");
    private static final String RESCUE = lines(
            "if ! clean; then",
            "  echo STEP cleanup-owner-residue",
            "  read_hotspot; [ \"$mode\" != local ] || die '隔离热点仍在运行，保留保护规则'",
            "  preflight",
            "  batch=0; remove_owned || :",
            "  snapshot",
            "fi");
}
