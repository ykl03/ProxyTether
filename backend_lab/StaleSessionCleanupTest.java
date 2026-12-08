package com.proxyTether.session;

public final class StaleSessionCleanupTest {
    private static int n;
    private static void check(boolean ok) { ++n; if (!ok) throw new AssertionError("cleanup check " + n); }
    public static void main(String[] args) throws Exception {
        String s = StaleSessionCleanup.script();
        check(s.indexOf("flock -xn 0 <&9") >= 0 && s.indexOf("flock -xn 0 <&9") < s.indexOf("mv "));
        check(s.contains("ip6tables -w 2 -S >"));
        check(s.contains("iptables -w 2 -t nat -S >"));
        check(s.contains("ip -4 route show table all >"));
        check(s.contains("^(17690|17691):"));
        check(s.contains("v==tag"));
        check(s.contains("保留优先级被其他策略占用"));
        check(s.contains("清理后仍有共享残留"));
        check(s.contains("隔离热点仍在运行"));
        check(!s.contains("cmd wifi"));
        check(!s.contains("fib=$(ip -4 route"));
        check(!s.contains("v4=$(iptables"));
        check(s.indexOf("LocalHotspotState") < s.indexOf("\nremove_owned ||"));
        check(s.contains("--noflush -w 2") && s.contains("ip -4 -batch -"));
        check(!s.contains("-j ACCEPT"));
        check(!s.contains("eval ") && !s.contains(". \"$J\""));
        check(s.contains("safe_file \"$J\""));
        check(s.contains("无记录但仍有残留"));
        check(s.contains("snapshot\nclean || die"));
        check(RootScript.retire("abcdef123456").contains("batch=0; remove_owned || :"));
        check(s.contains("set -f"));
        if (args.length == 1) java.nio.file.Files.write(java.nio.file.Paths.get(args[0]), s.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        if (args.length == 2) {
            // Used by verified_shutdown_test.sh; replace device paths, not validation or deletion logic.
            String retire = RootScript.retire("abcdef123456").replace(RootScript.STATE_DIR, "state")
                    .replace("/sys/class/net/", "sys/").replace("/proc/sys/net/ipv6/conf/", "sys/");
            java.nio.file.Files.write(java.nio.file.Paths.get(args[0]), retire.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            String arm = RootScript.arm(new RootScript.Plan("abcdef123456", "tun0", 73, "1.1.1.1", 18399, 17690, 17691));
            java.nio.file.Files.write(java.nio.file.Paths.get(args[1]), arm.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        System.out.println("PASS " + n + " manual stale journal guard checks");
    }
}
