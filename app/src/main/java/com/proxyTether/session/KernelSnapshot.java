package com.proxyTether.session;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Strict parse of live, not historical, Android tethering state and downstream IPv4. */
public final class KernelSnapshot {
    private static final Pattern ACTIVE = Pattern.compile("^\\s*([A-Za-z0-9_.-]+) - (TetheredState|LocalHotspotState) - lastError = (-?[0-9]+)\\b.*$");
    private static final Pattern IPV4 = Pattern.compile("^\\s*[0-9]+:\\s+([A-Za-z0-9_.-]+)\\s+inet\\s+([0-9.]+/[0-9]{1,2})\\b.*$");

    public static final class Hotspot {
        public final String iface, gateway, subnet, cidr;
        public final boolean localOnly;
        private Hotspot(String iface, String gateway, String subnet, String cidr, boolean localOnly) {
            this.iface=iface; this.gateway=gateway; this.subnet=subnet; this.cidr=cidr; this.localOnly=localOnly;
        }
    }

    private KernelSnapshot() { }

    /** null only for definitely zero LIVE tethered or local-only interfaces. */
    public static String liveHotspotIface(String tetherDump) {
        List<Interface> active = parseLive(tetherDump);
        return active.isEmpty() ? null : active.get(0).iface;
    }

    public static Hotspot hotspot(String tetherDump, String addressDump) {
        List<Interface> active = parseLive(tetherDump);
        if (active.isEmpty()) return null;
        if (addressDump == null) throw new IllegalStateException("Missing live IPv4 address readback");
        Interface owner = active.get(0);
        String address = null;
        for (String line : addressDump.split("\\r?\\n")) {
            Matcher match = IPV4.matcher(line);
            if (!match.matches() || !owner.iface.equals(match.group(1))) continue;
            if (address != null) throw new IllegalStateException("Ambiguous downstream IPv4 address");
            address = match.group(2);
        }
        if (address == null) throw new IllegalStateException("Downstream IPv4 address not present");
        String[] pieces = address.split("/", -1);
        int prefix = Integer.parseInt(pieces[1]);
        if (prefix < 16 || prefix > 30) throw new IllegalStateException("Unexpected AP subnet prefix");
        int ipv4 = parseIpv4(pieces[0]);
        int mask = -1 << (32 - prefix);
        int base = ipv4 & mask;
        if (ipv4 == base || ipv4 == (base | ~mask)) throw new IllegalStateException("Invalid AP gateway");
        if ((base & 0xff000000) != 0x0a000000 && (base & 0xfff00000) != 0xac100000
                && (base & 0xffff0000) != 0xc0a80000) throw new IllegalStateException("Non-private AP subnet");
        return new Hotspot(owner.iface, pieces[0], text(base)+"/"+prefix, address, owner.localOnly);
    }

    private static List<Interface> parseLive(String dump) {
        if (dump == null) throw new IllegalStateException("Missing live tether dump");
        int begin = dump.indexOf("\n  Tether state:");
        if (begin < 0 && dump.startsWith("  Tether state:")) begin = 0;
        if (begin < 0) throw new IllegalStateException("Tether state section unavailable");
        int end = dump.indexOf("\n  Hardware offload:", begin+1);
        if (end < 0) throw new IllegalStateException("Incomplete live tether dump");
        String live = dump.substring(begin, end);
        List<Interface> active = new ArrayList<Interface>();
        for (String line : live.split("\\r?\\n")) {
            if (!line.contains(" - TetheredState") && !line.contains(" - LocalHotspotState")) continue;
            Matcher match = ACTIVE.matcher(line);
            if (!match.matches()) throw new IllegalStateException("Unrecognized live tether entry");
            String iface = match.group(1);
            if (!iface.matches("[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")) throw new IllegalStateException("Invalid tether interface");
            if (!"0".equals(match.group(3))) throw new IllegalStateException("Active tether reports error");
            boolean local = "LocalHotspotState".equals(match.group(2));
            if (!iface.startsWith("ap_br_") && !iface.startsWith("wlan") && !iface.startsWith("softap")) {
                throw new IllegalStateException("Unrelated active tethering interface");
            }
            active.add(new Interface(iface, local));
        }
        if (active.size() > 1) throw new IllegalStateException("Multiple active tether interfaces");
        return active;
    }

    private static int parseIpv4(String s) {
        String[] segments = s.split("\\.", -1);
        if (segments.length != 4) throw new IllegalStateException("Invalid IPv4 address");
        int result = 0;
        for (String field : segments) {
            if (!field.matches("0|[1-9][0-9]{0,2}")) throw new IllegalStateException("Non-canonical IPv4");
            int n = Integer.parseInt(field);
            if (n > 255) throw new IllegalStateException("IPv4 octet out of range");
            result = (result << 8) | n;
        }
        return result;
    }
    private static String text(int ip) {
        return (ip>>>24)+"."+((ip>>>16)&255)+"."+((ip>>>8)&255)+"."+(ip&255);
    }
    private static final class Interface {
        final String iface;
        final boolean localOnly;
        Interface(String iface, boolean localOnly) { this.iface=iface;this.localOnly=localOnly; }
    }
}
