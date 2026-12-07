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
        if (args.length == 1) Files.write(Paths.get(args[0]), submit.getBytes(StandardCharsets.UTF_8));
        System.out.println("PASS " + checks + " detached tile submission checks");
    }
}
