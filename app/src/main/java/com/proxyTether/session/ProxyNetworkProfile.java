package com.proxyTether.session;

import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.Objects;

/** Shared VPN admission test for initial activation and a reconnect. No app or tunnel-name heuristics. */
final class ProxyNetworkProfile {
    final Network network;
    final String iface, dns;
    final Ipv4PrefixSet scope;

    private ProxyNetworkProfile(Network network, String iface, String dns, Ipv4PrefixSet scope) {
        this.network = network; this.iface = iface; this.dns = dns; this.scope = scope;
    }

    static ProxyNetworkProfile read(ConnectivityManager cm) {
        if (cm == null) throw new IllegalStateException("网络服务不可用");
        Network selected = null;
        for (Network network : cm.getAllNetworks()) {
            NetworkCapabilities caps = cm.getNetworkCapabilities(network);
            if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                    || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue;
            if (selected != null) throw new IllegalStateException("检测到多个代理网络，请只保留一个连接");
            selected = network;
        }
        if (selected == null) throw new IllegalStateException("未检测到代理网络，请先连接再开启共享");
        LinkProperties link = cm.getLinkProperties(selected);
        if (link == null) throw new IllegalStateException("无法读取代理网络 路由");
        String iface = RootScript.iface(link.getInterfaceName());
        boolean ipv4Address = false;
        for (LinkAddress a : link.getLinkAddresses()) {
            if (usable(a.getAddress())) ipv4Address = true;
        }
        if (!ipv4Address) throw new IllegalStateException("VPN 未配置 IPv4 地址");
        Ipv4PrefixSet.Builder b = new Ipv4PrefixSet.Builder();
        for (RouteInfo r : link.getRoutes()) {
            if (!(r.getDestination().getAddress() instanceof Inet4Address)) continue;
            String cidr = r.getDestination().getAddress().getHostAddress() + "/" + r.getDestination().getPrefixLength();
            Ipv4PrefixSet.Target target;
            if (r.getType() == RouteInfo.RTN_UNICAST) {
                // Do not misclassify an unsupported tunnel route as a direct exception.
                if (!iface.equals(r.getInterface()) || r.hasGateway()) {
                    throw new IllegalStateException("VPN 包含无法安全接管的 IPv4 路由");
                }
                target = Ipv4PrefixSet.Target.VPN;
            } else if (r.getType() == RouteInfo.RTN_THROW) target = Ipv4PrefixSet.Target.DIRECT;
            else if (r.getType() == RouteInfo.RTN_UNREACHABLE) target = Ipv4PrefixSet.Target.BLOCK;
            else throw new IllegalStateException("VPN 包含不支持的 IPv4 路由类型");
            b.put(cidr, target);
        }
        Ipv4PrefixSet scope = b.build();
        if (scope.vpn.isEmpty()) throw new IllegalStateException("VPN 没有声明可用的 IPv4 目的网段");
        for (InetAddress candidate : link.getDnsServers()) {
            if (usable(candidate) && scope.target(candidate.getHostAddress()) == Ipv4PrefixSet.Target.VPN) {
                return new ProxyNetworkProfile(selected, iface, candidate.getHostAddress(), scope);
            }
        }
        throw new IllegalStateException("VPN 没有提供隧道内可用的 IPv4 DNS");
    }

    boolean sameBinding(ProxyNetworkProfile other) {
        return other != null && iface.equals(other.iface) && dns.equals(other.dns) && scope.equals(other.scope);
    }

    static final class Physical {
        final long netId;
        final String iface, gateway;

        Physical(long netId, String iface, String gateway) {
            if (netId < 1 || netId > 65535) throw new IllegalArgumentException("Android netId");
            this.netId = netId;
            this.iface = RootScript.iface(iface);
            this.gateway = gateway == null ? null : RootScript.ipv4(gateway);
        }

        boolean same(Physical other) {
            return other != null && netId == other.netId && iface.equals(other.iface)
                    && Objects.equals(gateway, other.gateway);
        }
    }

    /**
     * Reads ConnectivityService's *system* default rather than this app's VPN overlay.
     *
     * <p>The netId-to-interface mapping is taken from the service's own dump, not from
     * {@code getAllNetworks()}: that call reflects what this (often frozen) app may use, and it
     * simply does not contain the underlying physical network while a VPN is the default. Only
     * the address-free facts are used — the numeric default netId and the interface name — and the
     * gateway then comes from that interface's own kernel default route.
     */
    /** Pure parse of ConnectivityService's dump: the system default netId and its interface. */
    static String[] parseDefaultNetwork(String dump, String vpnIface) {
        if (dump == null) throw new IllegalStateException("无法确定 Android 普通上游");
        java.util.regex.Matcher active = java.util.regex.Pattern
                .compile("(?m)^Active default network: ([0-9]{1,5})$").matcher(dump);
        if (!active.find()) throw new IllegalStateException("无法确定 Android 普通上游");
        long id = Long.parseLong(active.group(1));
        String marker = "network{" + id + "}";
        int start = dump.indexOf(marker);
        if (start < 0) throw new IllegalStateException("无法确定 Android 普通上游");
        // A block ends at the next agent; the interface belongs to this agent only.
        int next = dump.indexOf("NetworkAgentInfo{", start + marker.length());
        String block = next > start ? dump.substring(start, next) : dump.substring(start);
        java.util.regex.Matcher name = java.util.regex.Pattern
                .compile("InterfaceName: ([A-Za-z0-9_][A-Za-z0-9_.-]{0,14})").matcher(block);
        if (!name.find()) throw new IllegalStateException("普通上游接口不可用");
        String iface = RootScript.iface(name.group(1));
        if (iface.equals(vpnIface)) throw new IllegalStateException("普通上游与 VPN 相同");
        if (!block.contains("NOT_VPN")) throw new IllegalStateException("Android 默认网络本身是 VPN");
        return new String[]{Long.toString(id), iface};
    }

    static Physical readPhysical(ConnectivityManager cm, String vpnIface) {
        SafeRoot.Result read = SafeRoot.exec("dumpsys connectivity", 4_000L);
        if (read.code != 0) throw new IllegalStateException("无法读取 Android 网络状态");
        String[] parsed = parseDefaultNetwork(read.out, vpnIface);
        long id = Long.parseLong(parsed[0]);
        String iface = parsed[1];
        // Android keeps mobile defaults in a per-interface table, not in "main", so the whole
        // routing database has to be searched. Any table name or interface name would be
        // device-specific; only "a default on this interface, IPv4, unicast" is a portable fact.
        SafeRoot.Result routes = SafeRoot.exec("ip -4 route show table all", 3_000L);
        if (routes.code != 0) throw new IllegalStateException("无法读取普通上游路由");
        return new Physical(id, iface, parseGateway(routes.out, iface));
    }

    /** Table-agnostic default-gateway lookup; null means an on-link default. */
    static String parseGateway(String routes, String iface) {
        if (routes == null) throw new IllegalStateException("普通上游没有 IPv4 默认路由");
        String gateway = null;
        boolean found = false;
        for (String line : routes.split("\\r?\\n")) {
            String[] tokens = line.trim().split("\\s+");
            if (tokens.length < 3 || !"default".equals(tokens[0])) continue;
            java.util.List<String> parts = java.util.Arrays.asList(tokens);
            int dev = parts.indexOf("dev");
            if (dev < 1 || dev + 1 >= tokens.length || !iface.equals(tokens[dev + 1])) continue;
            int via = parts.indexOf("via");
            String candidate = via >= 0 && via + 1 < tokens.length ? tokens[via + 1] : null;
            if (candidate != null && !candidate.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}")) {
                throw new IllegalStateException("普通上游网关格式异常");
            }
            if (found && !Objects.equals(gateway, candidate)) {
                throw new IllegalStateException("普通上游存在多个 IPv4 默认网关");
            }
            gateway = candidate;
            found = true;
        }
        if (!found) throw new IllegalStateException("普通上游没有 IPv4 默认路由");
        return gateway;
    }

    private static boolean usable(InetAddress a) {
        return a instanceof Inet4Address && !a.isAnyLocalAddress() && !a.isLoopbackAddress()
                && !a.isLinkLocalAddress() && !a.isMulticastAddress();
    }
}
