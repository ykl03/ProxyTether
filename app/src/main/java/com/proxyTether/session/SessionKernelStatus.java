package com.proxyTether.session;

/** Read-only root probe: the app may not see the AP interface or root-owned files. */
final class SessionKernelStatus {
    enum State {
        UNKNOWN, ABSENT, RESIDUE, PAUSED, COMMITTED, HOTSPOT_GONE, FOREIGN_HOTSPOT;

        boolean armed() { return this == COMMITTED || this == PAUSED; }
        boolean canRequestRetire() {
            return armed() || this == RESIDUE || this == HOTSPOT_GONE || this == FOREIGN_HOTSPOT;
        }
    }

    private static final String PROBE = "J=" + RootScript.STATE_FILE + "\n"
            + "A=" + RootScript.ARM_RESULT + "\n"
            + "if [ ! -f \"$J\" ]; then echo ABSENT; exit 0; fi\n"
            + "journal=$(cat \"$J\") || exit 1\n"
            + "ap=$(printf '%s\\n' \"$journal\" | sed -n 's/^AP=//p')\n"
            + "vpn=$(printf '%s\\n' \"$journal\" | sed -n 's/^VPN=//p')\n"
            + "tag=$(printf '%s\\n' \"$journal\" | sed -n 's/^TAG=//p')\n"
            + "residue() { echo RESIDUE; exit 0; }\n"
            + "printf '%s\\n' \"$ap\" \"$vpn\" | grep -Eqv '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$' && residue\n"
            + "printf '%s\\n' \"$tag\" | grep -Eq '^pxt4:[a-f0-9]{12}$' || residue\n"
            + "[ -n \"$ap\" ] && [ -n \"$vpn\" ] && [ \"$ap\" != \"$vpn\" ] || residue\n"
            // The AP interface disappearing is a different failure from a VPN interruption: the
            // platform destroyed the hotspot, so there is nothing left to keep forwarding for.
            // Report it distinctly instead of waiting out a VPN grace that cannot help. The name
            // has been validated above, so it is safe to embed in this probe.
            + "if ! ip -o link show dev \"$ap\" >/dev/null 2>&1; then echo HOTSPOT_GONE; exit 0; fi\n"
            // A live hotspot of a different kind means the platform replaced our isolated AP with
            // an ordinary tethered one. Our tagged rules no longer describe anything real, and
            // leaving them installed both filters that hotspot and blocks the next enable, so the
            // state must be reported separately and torn down instead of being treated as "ours".
            + "tether=$(dumpsys tethering) || exit 1\n"
            + "live=$(printf '%s\\n' \"$tether\" | sed -n '/^  Tether state:/,/^  Hardware offload:/p')\n"
            + "ours=$(printf '%s\\n' \"$live\" | grep -Fq \"    $ap - LocalHotspotState - lastError = 0\" && echo yes || echo no)\n"
            + "if [ \"$ours\" = no ] && printf '%s\\n' \"$live\" | grep -q ' - TetheredState - '; then echo FOREIGN_HOTSPOT; exit 0; fi\n"
            + "printf '%s\\n' \"$live\" | grep -Fq \"    $ap - LocalHotspotState - lastError = 0\" || residue\n"
            + "printf '%s\\n' \"$live\" | grep -Fq '    Current upstream interface(s): null' || residue\n"
            + "[ \"$(cat \"/proc/sys/net/ipv6/conf/$ap/disable_ipv6\" 2>/dev/null)\" = 1 ] || residue\n"
            + "link=$(ip -o link show dev \"$ap\") || residue\n"
            + "idx=${link%%:*}\n"
            + "iptables -w 2 -C FORWARD -i \"$ap\" -m comment --comment \"$tag\" -j PXT4_G4 || residue\n"
            + "iptables -w 2 -C FORWARD -o \"$ap\" -m comment --comment \"$tag\" -j PXT4_G4 || residue\n"
            + "if iptables -w 2 -C PXT4_G4 -m comment --comment \"$tag\" -j DROP 2>/dev/null; then\n"
            + "  echo \"PAUSED $vpn $idx\"; printf '%s\\n' \"$journal\"; echo END_JOURNAL; cat \"$A\"; exit\n"
            + "fi\n"
            + "ip -o link show dev \"$vpn\" >/dev/null 2>&1 || residue\n"
            + "policy=$(ip -4 rule show) || exit 1\n"
            + "printf '%s\\n' \"$policy\" | awk '{$1=$1; print}' | grep -Fxq \"17690: from all iif $ap lookup 18399\" || residue\n"
            + "printf '%s\\n' \"$policy\" | awk '{$1=$1; print}' | grep -Fxq \"17691: from all iif $ap unreachable\" || residue\n"
            + "route=$(ip -4 route show table 18399) || residue\n"
            + "jget() { printf '%s\\n' \"$journal\" | sed -n \"s/^$1=//p\"; }\n"
            + "if [ \"$(jget SPLIT)\" = 1 ]; then\n"
            + "  computed=$(ip -4 route show table 18399 | LC_ALL=C sort | sha256sum | awk '{print $1}'); [ \"$computed\" = \"$(jget FIB_HASH)\" ] || residue\n"
            + "  allow_hash=$(iptables -w 2 -S PXT4_A4 | sha256sum | awk '{print $1}') || exit 1\n"
            + "  nat_hash=$(iptables -w 2 -t nat -S | grep -F -- \"$tag\" | sha256sum | awk '{print $1}') || exit 1\n"
            + "  [ \"$allow_hash\" = \"$(jget ALLOW_HASH)\" ] || residue\n"
            + "  [ \"$nat_hash\" = \"$(jget NAT_HASH)\" ] || residue\n"
            + "  up_id=$(jget UP_ID); printf '%s\\n' \"$up_id\" | grep -Eq '^[0-9]{1,5}$' || residue\n"
            + "  if [ \"$up_id\" != 0 ]; then dumpsys connectivity 2>/dev/null | sed -n 's/^Active default network: //p' | head -1 | grep -Fxq \"$up_id\" || residue; fi\n"
            + "else\n"
            + "  [ \"$(printf '%s\\n' \"$route\" | awk '{$1=$1; print}')\" = \"default dev $vpn proto static scope link\" ] || residue\n"
            + "fi\n"
            + "iptables -w 2 -C PXT4_G4 -m comment --comment \"$tag\" -j PXT4_A4 || residue\n"
            + "iptables -w 2 -C FORWARD -i \"$ap\" -m comment --comment \"$tag\" -j PXT4_G4 || residue\n"
            + "iptables -w 2 -C FORWARD -o \"$ap\" -m comment --comment \"$tag\" -j PXT4_G4 || residue\n"
            + "echo \"LIVE $vpn $idx\"\n"
            + "printf '%s\\n' \"$journal\"\n"
            + "echo END_JOURNAL\ncat \"$A\"\n";

    static State read() {
        try {
            SafeRoot.Result r = SafeRoot.exec(PROBE);
            if (r.code != 0) {
                android.util.Log.w("ProxyTetherReadback", "Probe exit=" + r.code + " output="
                        + r.out.substring(0, Math.min(240, r.out.length())));
                return State.UNKNOWN;
            }
            String out = r.out.replace("\r", "").trim();
            if (out.equals("ABSENT")) return State.ABSENT;
            if (out.equals("HOTSPOT_GONE")) return State.HOTSPOT_GONE;
            if (out.equals("FOREIGN_HOTSPOT")) return State.FOREIGN_HOTSPOT;
            if (out.endsWith("\nRESIDUE") || out.equals("RESIDUE")) return State.RESIDUE;
            int first = out.indexOf('\n');
            int end = out.indexOf("\nEND_JOURNAL\n");
            boolean paused = out.startsWith("PAUSED ");
            if (first < 0 || end <= first || (!paused && !out.startsWith("LIVE "))) {
                android.util.Log.w("ProxyTetherReadback", "Unrecognized probe output="
                        + out.substring(0, Math.min(240, out.length())));
                return State.UNKNOWN;
            }
            String[] live = out.substring(paused ? 7 : 5, first).split(" ");
            if (live.length != 2) return State.UNKNOWN;
            return SessionReadback.committed(out.substring(first + 1, end),
                    out.substring(end + "\nEND_JOURNAL\n".length()), live[0], Integer.parseInt(live[1]))
                    ? (paused ? State.PAUSED : State.COMMITTED) : State.RESIDUE;
        } catch (RuntimeException error) {
            android.util.Log.w("ProxyTetherReadback", "Probe unavailable: " + error.getMessage());
            return State.UNKNOWN;
        }
    }

    private SessionKernelStatus() { }
}
