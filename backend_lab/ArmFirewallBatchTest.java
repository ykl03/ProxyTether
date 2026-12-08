package com.proxyTether.session;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Emits only the firewall stages and gate publication for arm_firewall_batch_test.sh. */
public final class ArmFirewallBatchTest {
    public static void main(String[] args) throws Exception {
        Ipv4PrefixSet.Builder split = new Ipv4PrefixSet.Builder();
        split.put("0.0.0.0/1", Ipv4PrefixSet.Target.VPN);
        split.put("128.0.0.0/2", Ipv4PrefixSet.Target.DIRECT);
        split.put("192.0.0.0/2", Ipv4PrefixSet.Target.BLOCK);
        Ipv4PrefixSet.Builder full = new Ipv4PrefixSet.Builder();
        full.put("0.0.0.0/0", Ipv4PrefixSet.Target.VPN);
        String legacy = RootScript.arm(new RootScript.Plan("abcdefabcdef", "tun0", 15, "172.19.0.2", 18399, 17690, 17691));
        String fullArm = RootScript.arm(new RootScript.Plan("abcdefabcdef", "tun0", 15, "172.19.0.2", 18399, 17690, 17691, full.build(), null));
        String splitArm = RootScript.arm(new RootScript.Plan("abcdefabcdef", "tun0", 15, "172.19.0.2", 18399, 17690, 17691,
                split.build(), new ProxyNetworkProfile.Physical(104, "wlan0", null)));
        for (String arm : new String[]{legacy, fullArm, splitArm}) {
            int closed = arm.indexOf("fw_stage iptables-restore iptables filter closed_v4");
            int v6 = arm.indexOf("fw_stage ip6tables-restore ip6tables filter ipv6_guards");
            int policy = arm.indexOf("echo STEP policy-route");
            int allow = arm.indexOf("fw_stage iptables-restore iptables filter allow_v4");
            int nat = arm.indexOf("fw_stage iptables-restore iptables nat nat_v4");
            int verify = arm.indexOf("verify_armed || die", arm.indexOf("echo STEP verify"));
            int gate = arm.indexOf("$V4 -R ");
            if (closed < 0 || !(closed < v6 && v6 < policy && policy < allow && allow < nat && nat < verify && verify < gate)) {
                throw new AssertionError("Firewall stage order changed");
            }
            if (arm.indexOf("echo STEP disable-downstream-ipv6") >= closed || arm.indexOf("SUBNET=$SUBNET") >= closed) {
                throw new AssertionError("Batch must follow IPv6 disable and journal ownership");
            }
        }
        if (args.length == 1) {
            Path dir = Path.of(args[0]);
            Files.createDirectories(dir);
            writeStages(dir.resolve("legacy.sh"), legacy);
            writeStages(dir.resolve("full.sh"), fullArm);
            writeStages(dir.resolve("split.sh"), splitArm);
        }
        System.out.println("PASS opening stage ordering (legacy, full, split)");
    }

    private static void writeStages(Path file, String arm) throws Exception {
        // No Android commands before/after this segment can run. Bash tests intercept every
        // firewall, route and dumpsys command and use an entirely separate local journal.
        String vars = arm.substring(arm.indexOf("TAG="), arm.indexOf("die()"));
        String helpers = arm.substring(arm.indexOf("fw_rule()"), arm.indexOf("verify_armed()"));
        String stages = arm.substring(arm.indexOf("echo STEP closed-gate"), arm.indexOf("rm -f \"$SECRETFILE\""));
        Files.writeString(file, vars + "AP=wlan2\nAPIP=192.168.55.1\nSUBNET=192.168.55.0/24\nSTATEFILE=journal\n"
                + helpers + stages + "echo VPTOK\n", StandardCharsets.UTF_8);
    }
}
