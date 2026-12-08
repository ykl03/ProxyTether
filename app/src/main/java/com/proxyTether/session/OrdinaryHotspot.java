package com.proxyTether.session;

import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Uses the platform's normal hotspot path; never installs sharing rules or changes IPv6. */
final class OrdinaryHotspot {
    enum Mode { OFF, ORDINARY, UNKNOWN }

    private static final String AP_PATTERN = "(?:wlan[0-9]+|ap_br_[A-Za-z0-9_.-]+|softap[A-Za-z0-9_.-]*)";
    private static final Pattern ROW = Pattern.compile("(?m)^\\s*(\\S+) - (LocalHotspotState|TetheredState) - lastError = (\\d+)[ \\t]*$");

    private OrdinaryHotspot() { }

    static Mode mode(String dump) {
        if (dump == null) return Mode.UNKNOWN;
        dump = "\n" + dump.replace("\r", "");
        int from = dump.indexOf("\n  Tether state:");
        int to = from < 0 ? -1 : dump.indexOf("\n  Hardware offload:", from);
        if (to <= from) return Mode.UNKNOWN;
        String live = dump.substring(from, to);
        Matcher rows = ROW.matcher(live);
        if (!rows.find()) {
            return live.contains(" - TetheredState - ") || live.contains(" - LocalHotspotState - ")
                    ? Mode.UNKNOWN : Mode.OFF;
        }
        return rows.group(1).matches(AP_PATTERN) && "TetheredState".equals(rows.group(2))
                && "0".equals(rows.group(3)) && !rows.find() ? Mode.ORDINARY : Mode.UNKNOWN;
    }

    static boolean valid(String ssid, String pass) {
        if (ssid == null || ssid.isEmpty() || ssid.getBytes(StandardCharsets.UTF_8).length > 32
                || ssid.indexOf('\0') >= 0 || ssid.endsWith("\n") || pass == null) return false;
        return pass.isEmpty() || pass.matches("[ -~]{8,63}");
    }

    private static String preflight() {
        return "set -u\nset -o pipefail\n"
                + "die() { echo \"VPTFAIL $1\"; exit 1; }\n"
                + "mkdir -p " + RootScript.STATE_DIR + " || die '无法建立状态目录'\n"
                + RootScript.operationLock()
                + "[ ! -e " + RootScript.STATE_FILE + " ] && [ ! -L " + RootScript.STATE_FILE + " ] || die '仍有旧共享记录，请先清理'\n"
                + "clean() {\n"
                + "  matches=$( { case \"$1\" in v4) iptables -w 2 -S;; v6) ip6tables -w 2 -S;; nat) iptables -w 2 -t nat -S;; policy) ip -4 rule show;; routes) ip -4 route show table all;; esac; } | awk '/pxt4:|PXT4_|^(17690|17691):| table 18399( |$)/ {found=1} END {print found+0}') || die '无法核对旧共享规则'\n"
                + "  [ \"$matches\" = 0 ] || die '仍有旧共享规则，请先清理'\n"
                + "}\n"
                + "for check in v4 v6 nat policy routes; do clean \"$check\"; done\n"
                + "read_ap() {\n"
                + "  live=$(dumpsys -t 4 tethering | sed -n '/^  Tether state:/,/^  Hardware offload:/p') || return 1\n"
                + "  printf '%s\\n' \"$live\" | grep -Fxq '  Hardware offload:' || return 1\n"
                + "  rows=$(printf '%s\\n' \"$live\" | grep -E ' - (LocalHotspotState|TetheredState) - ' || true)\n"
                + "}\n"
                + "is_ordinary() { [ \"$(printf '%s\\n' \"$rows\" | wc -l)\" -eq 1 ] && printf '%s\\n' \"$rows\" | grep -Eq '^    (wlan[0-9]+|ap_br_[A-Za-z0-9_.-]+|softap[A-Za-z0-9_.-]*) - TetheredState - lastError = 0$'; }\n"
                + "read_ap || die '无法读取热点状态'\n";
    }

    static String start(String ssid, String pass) {
        if (!valid(ssid, pass)) throw new IllegalArgumentException("已保存的热点配置不可用");
        return preflight()
                + "[ -z \"$rows\" ] || die '热点状态已改变，请重试'\n"
                // A VPN hidden from the ordinary app must not silently turn a VPN request into plain tethering.
                + "vpn_state=$(dumpsys -t 4 connectivity | awk '/^Active default network:/ {seen=1} /NetworkAgentInfo[{]network[{]/ && (/ni[{]VPN / || /Transports: [A-Z_|]*VPN([| ]|$)/) {vpn=1} END {if(!seen) print \"UNKNOWN\"; else if(vpn) print \"VPN\"; else print \"NONE\"}') || die '无法核实 VPN 状态'\n"
                + "[ \"$vpn_state\" = NONE ] || die '系统有 VPN 或无法核实 VPN 状态，未开启普通热点'\n"
                + RootScript.secrets(ssid, pass)
                + "SSID=$(printf '%s' \"$SSID_B64\" | base64 -d) || die '热点配置无效'\n"
                + "PASS=$(printf '%s' \"$PASS_B64\" | base64 -d) || die '热点配置无效'\n"
                + "cmd wifi start-softap \"$SSID\" \"$SEC\" \"$PASS\" >/dev/null 2>&1 || die '系统拒绝开启普通热点'\n"
                + "i=0; while [ $i -lt 30 ]; do\n"
                + "  if read_ap && is_ordinary && printf '%s\\n' \"$live\" | grep -Eq '^    Current upstream interface\\(s\\): \\[[^]]+\\]'; then echo VPTTILE ordinary; echo VPTOK; exit 0; fi\n"
                + "  sleep 1; i=$((i+1))\n"
                + "done\n"
                + "if read_ap && is_ordinary; then die '普通热点已启动，但暂未核实可用上游'; fi\n"
                + "die '未确认普通热点已启动'\n";
    }

    static String stop() {
        return preflight()
                + "[ -n \"$rows\" ] || { echo VPTTILE off; echo VPTOK; exit 0; }\n"
                + "is_ordinary || die '当前不是可确认的普通 WLAN 热点，未关闭'\n"
                + "cmd wifi stop-softap >/dev/null 2>&1 || die '系统拒绝关闭普通热点'\n"
                + "i=0; while [ $i -lt 20 ]; do\n"
                + "  if read_ap && [ -z \"$rows\" ]; then echo VPTTILE off; echo VPTOK; exit 0; fi\n"
                + "  sleep 1; i=$((i+1))\n"
                + "done\n"
                + "die '未确认普通热点已关闭'\n";
    }
}
