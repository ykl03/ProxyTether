package com.proxyTether.session;

public final class ProxyReconnectTest {
    private static void check(boolean condition) { if (!condition) throw new AssertionError(); }
    public static void main(String[] args) {
        ProxyReconnect grace = new ProxyReconnect();
        check(!grace.waiting());
        grace.begin(2000);
        check(grace.waiting() && grace.deadline() == 7000);
        check(!grace.expired(6999));
        check(grace.expired(7000));
        grace.begin(6999);
        check(grace.deadline() == 7000);
        grace.reset();
        check(!grace.expired(10000));
        grace.begin(10000);
        check(grace.deadline() == 15000);
        RootScript.Plan p = new RootScript.Plan("abcdef012345", "testvpn8", 14, "192.0.2.53", 18399, 17690, 17691);
        check(ProxyReconnect.compatible(p, "testvpn8", "192.0.2.53"));
        check(!ProxyReconnect.compatible(p, "testvpn9", "192.0.2.53"));
        check(!ProxyReconnect.compatible(p, "testvpn8", "192.0.2.54"));
        String code = ProxyReconnect.command(p, 17, 15000);
        check(code.lastIndexOf("identity; within") < code.lastIndexOf("-j PXT4_A4"));
        check(!code.contains("stop-lohs") && !code.contains("start-lohs") && !code.contains("route replace"));
        if (args.length == 1) {
            try { java.nio.file.Files.write(java.nio.file.Paths.get(args[0]), code.getBytes(java.nio.charset.StandardCharsets.UTF_8)); }
            catch (java.io.IOException e) { throw new AssertionError(e); }
        }
        System.out.println("PASS 12 VPN reconnect grace checks");
    }
}
