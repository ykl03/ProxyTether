package com.proxyTether.session;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Stops IPv6 being handed to downstream clients at the source.
 *
 * <p>Places the downstream AP bridge in {@code disable_ipv6=1}. The interface then carries
 * no global prefix, so the platform has nothing to advertise and nothing to assign, and a
 * client that joins the hotspot cannot be given a global IPv6 address. Only per-interface
 * {@code conf/<iface>} files are written: {@code conf/all} and {@code conf/default} are
 * never touched, and the phone's own uplinks (rmnet, tun, wlan) keep their IPv6.
 *
 * <p>This does NOT replace tagged firewall suppression, and is not a standalone proof of
 * IPv6 containment. Measured on PD2520: after {@code disable_ipv6=1} removed the /64 from
 * the bridge, {@code dumpsys tethering} still listed the BPF rule
 * {@code ap_br_wlan2 [<old /64>] -> rmnet_data4}. The accelerated path does not follow the
 * interface's address state, so a client that already held an address from that prefix
 * still matched it. Stale-address traffic is stopped by {@link Ipv4OnlyGuard}'s tagged
 * DROP rules, not by this class.
 *
 * <p>Restoring the sysctl does not re-add a removed global address; only a hotspot restart
 * reconfigures the bridge. A restarted {@code ap_br_*} interface also starts back at the
 * platform default, so retirement is best-effort restoration of the recorded value.
 */
public final class Ipv6Downstream {
    /** Values the kernel accepts for this file; anything else is not a usable readback. */
    private static final Pattern FLAG = Pattern.compile("^[01]$");
    /** Global-scope address lines, e.g. "76: ap_br_wlan2    inet6 2409:...::bb/64 scope global ...". */
    private static final Pattern GLOBAL = Pattern.compile(
            "^\\s*[0-9]+:\\s+([A-Za-z0-9_.-]+)\\s+inet6\\s+([0-9a-fA-F:]+/[0-9]{1,3})\\s+scope\\s+global\\b.*$");
    /**
     * Any address line of the same {@code ip -o addr show} shape, whichever scope. Used to
     * reject unparseable output: silently treating a bad dump as "no addresses" would let a
     * failed readback pass the disable assertion.
     */
    private static final Pattern ANY_INET6 = Pattern.compile(
            "^\\s*[0-9]+:\\s+[A-Za-z0-9_.-]+\\s+inet6\\s+[0-9a-fA-F:]+/[0-9]{1,3}\\s+scope\\s+[A-Za-z0-9-]+\\b.*$");

    public final String iface;
    public final String owner;
    private final String path;

    public Ipv6Downstream(String iface, String owner) {
        if (iface == null || !iface.matches("[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")) {
            throw new IllegalArgumentException("Invalid downstream interface name");
        }
        if (owner == null || !owner.matches("[a-f0-9]{12}")) throw new IllegalArgumentException("Invalid owner token");
        this.iface = iface;
        this.owner = owner;
        this.path = "/proc/sys/net/ipv6/conf/" + iface + "/disable_ipv6";
    }

    /** Read-only probe of the current kernel flag. */
    public String readCommand() { return "cat " + path; }

    /** Scoped write; the interface only. Never conf/all or conf/default. */
    public String disableCommand() { return "echo 1 > " + path; }

    /**
     * Restores the exact value observed before arming. Only 0/1 are accepted, so a corrupt
     * capture can never be written back as an arbitrary kernel value.
     */
    public String restoreCommand(int original) {
        if (original != 0 && original != 1) throw new IllegalArgumentException("Unrecorded original flag");
        return "echo " + original + " > " + path;
    }

    /** Strict single-line readback; a multi-line or out-of-range answer is not a valid state. */
    public static int parseFlag(String output) {
        if (output == null) throw new IllegalStateException("Missing IPv6 flag readback");
        String text = output.trim();
        if (!FLAG.matcher(text).matches()) {
            throw new IllegalStateException("Unrecognized disable_ipv6 readback: " + text);
        }
        return Integer.parseInt(text);
    }

    /**
     * Global-scope IPv6 addresses currently configured on the interface. Empty means the
     * bridge holds no global prefix. Link-local (fe80::) is deliberately excluded: it is
     * self-generated and cannot be suppressed by the AP, so counting it would make this
     * check unsatisfiable.
     */
    public List<String> globalAddresses(String ipv6AddressDump) {
        List<String> result = new ArrayList<String>();
        if (ipv6AddressDump == null) throw new IllegalStateException("Missing IPv6 address readback");
        for (String line : ipv6AddressDump.split("\\r?\\n")) {
            String text = line.trim();
            if (text.isEmpty()) continue;
            if (!ANY_INET6.matcher(line).matches()) {
                throw new IllegalStateException("Unrecognized IPv6 address readback: " + text);
            }
            Matcher match = GLOBAL.matcher(line);
            if (!match.matches()) continue;
            if (!iface.equals(match.group(1))) continue;
            result.add(match.group(2));
        }
        return result;
    }

    /** Full assertion for one arm/health readback. Throws rather than reporting a soft state. */
    public void requireDisabled(String flagOutput, String ipv6AddressDump) {
        if (parseFlag(flagOutput) != 1) {
            throw new IllegalStateException("Downstream IPv6 is still enabled: " + iface);
        }
        List<String> globals = globalAddresses(ipv6AddressDump);
        if (!globals.isEmpty()) {
            throw new IllegalStateException("Downstream still holds a global IPv6 prefix: " + globals);
        }
    }
}