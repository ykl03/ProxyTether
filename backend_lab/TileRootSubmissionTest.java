package com.proxyTether.session;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

/** Checks the root submission wrapper without issuing hotspot or routes commands. */
public final class TileRootSubmissionTest {
    private static int checks;
    private static void expect(boolean ok) {
        if (!ok) throw new AssertionError("Root submit check " + (checks + 1));
        checks++;
    }
    public static void main(String[] args) throws Exception {
        String path = RootScript.STATE_DIR + "/tile-proof.sh";
        String result = RootScript.STATE_DIR + "/tile-proof.out";
        String submit = RootScript.submit(path, result, "echo 'STEP proof'\necho VPTOK\n");
        expect(submit.indexOf("umask 077") < submit.indexOf("<<'VPTSH'"));
        expect(submit.contains("0:755") && submit.contains("[ ! -L " + path + " ]"));
        expect(submit.indexOf("chmod 700") < submit.indexOf("setsid sh"));
        expect(submit.contains("setsid sh " + path + " > " + result + " 2>&1 < /dev/null &"));
        expect(submit.endsWith("echo LAUNCHED\n"));
        String withCallback = RootScript.submit(path, result, "echo VPTOK\n", true);
        expect(withCallback.indexOf("sh \"$1\"; code=$?") < withCallback.indexOf("am broadcast"));
        expect(withCallback.contains("--receiver-foreground -n com.proxyTether/.session.TileCompletionReceiver"));
        expect(withCallback.contains("TILE_TRANSACTION_FINISHED >/dev/null 2>&1"));
        for (String bad : new String[]{"/data/local/tmp/else.out", RootScript.STATE_DIR + "/../other.out",
                RootScript.STATE_DIR + "/bad;else.out"}) {
            try {
                RootScript.submit(path, bad, "echo VPTOK");
                throw new AssertionError("accepted invalid result: " + bad);
            } catch (IllegalArgumentException good) { checks++; }
        }
        String id = "0123456789abcdef0123456789abcdef";
        String tracked = RootScript.submitTracked(path, result, "echo VPTFAIL; exit 7\n", true, id);
        expect(tracked.indexOf("flock -xn 0 <&8") < tracked.indexOf("<<'VPTSH'"));
        expect(tracked.indexOf("sh \"$1\" 8>&-; code=$?") < tracked.indexOf("mv -f \"$3\" \"$4\""));
        expect(tracked.indexOf("mv -f \"$3\" \"$4\"") < tracked.indexOf("exec 8>&-"));
        expect(tracked.indexOf("exec 8>&-") < tracked.indexOf("TILE_TRANSACTION_FINISHED"));
        expect(tracked.contains(result + ".done." + id));
        int notice = tracked.indexOf("SYSTEMUI_TILE_RESULT");
        expect(!tracked.contains("cmd notification"));
        expect(tracked.contains("-p com.android.systemui"));
        expect(notice > tracked.indexOf("mv -f \"$3\" \"$4\""));
        expect(notice < tracked.indexOf("exec 8>&-\nelif"));
        expect(tracked.contains("\"$code\" = 0 ] && grep -Fxq VPTOK"));
        expect(!RootScript.submitTracked(path, result, "echo VPTOK", false, id).contains("SYSTEMUI_TILE_RESULT"));
        String timed = RootScript.submitTracked(path, result, "echo VPTOK", true, id, 1_234_567_890L);
        expect(timed.contains("VPTEXPIRED") && timed.contains("code=124"));
        expect(timed.contains("-lt 123456789"));
        expect(timed.indexOf("VPTEXPIRED") < timed.indexOf("recorded=0"));
        expect(!tracked.contains("/proc/uptime"));
        try {
            RootScript.submitTracked(path, result, "echo VPTOK", false, id, 5000L);
            throw new AssertionError("accepted a deadline without the tile flag");
        } catch (IllegalArgumentException good) { checks++; }
        String wait = RootScript.awaitCompletion(result, id);
        expect(wait.contains("timeout 150") && wait.contains("sleep 0.25"));
        expect(wait.contains("[ \"$token\" = \"$2\" ]") && wait.contains("READY %s"));
        expect(!wait.contains("VPTOK") && !wait.contains("VPTFAIL"));
        try {
            RootScript.awaitCompletion(result, "abc;echo");
            throw new AssertionError("accepted invalid receipt token");
        } catch (IllegalArgumentException good) { checks++; }
        if (args.length == 1) Files.write(Paths.get(args[0]), submit.getBytes(StandardCharsets.UTF_8));
        if (args.length == 2) {
            // No network commands or broadcasts: exercise the wrapper and rollback timing only.
            String fixture = "trap 'sleep 1; echo ROLLBACK_DONE' EXIT\necho 'VPTFAIL simulated'\nexit 7\n";
            Files.write(Paths.get(args[0]), RootScript.submitTracked(path, result, fixture, false, id)
                    .getBytes(StandardCharsets.UTF_8));
            Files.write(Paths.get(args[1]), wait.getBytes(StandardCharsets.UTF_8));
        }
        System.out.println("PASS " + checks + " detached tile submission checks");
    }
}