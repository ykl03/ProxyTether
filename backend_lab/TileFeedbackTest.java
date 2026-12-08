package com.proxyTether.session;

/** Host checks for OEMs that render only the primary label, and main-thread ordering policies. */
public final class TileFeedbackTest {
    private static int checks;
    private static void expect(boolean condition, String what) {
        if (!condition) throw new AssertionError(what);
        ++checks;
    }

    public static void main(String[] args) {
        TileFeedback pending = TileFeedback.working("");
        expect(pending.kind == TileFeedback.Kind.WORKING && pending.label.contains("切换"), "immediate transition label");
        for (String direction : new String[] {"正在开启热点…", "正在关闭热点…", "正在清理热点…"}) {
            expect(TileFeedback.working(direction).label.equals(direction), "direction on primary label");
            expect(!pending.sameAs(TileFeedback.working(direction)), "never deduplicate a new primary label");
        }
        expect(TileFeedback.PROXY.kind == TileFeedback.Kind.ON && TileFeedback.ORDINARY.kind == TileFeedback.Kind.ON,
                "both verified hotspot modes active");
        expect(!TileFeedback.PROXY.label.equals(TileFeedback.ORDINARY.label), "modes differ without subtitle");
        expect(TileFeedback.PAUSED.label.contains("暂停"), "pause visible without subtitle");
        expect(TileFeedback.UNKNOWN.kind == TileFeedback.Kind.OFF && TileFeedback.UNKNOWN.label.equals("热点待核实"),
                "never carry a stale active label while a fresh probe is pending");
        expect(TileFeedback.OFF.label.contains("已关闭") && TileFeedback.UNKNOWN.label.contains("待核实"), "off vs unknown");

        TileFeedback.OffLabel label = new TileFeedback.OffLabel();
        expect(label.display(TileFeedback.OFF, 100) == TileFeedback.OFF && label.remaining(100) == 1500, "show verified off for 1.5s");
        expect(label.display(TileFeedback.OFF, 1599) == TileFeedback.OFF && label.remaining(1599) == 1, "readback does not restart timer");
        expect(label.display(TileFeedback.OFF, 1600) == TileFeedback.OFF_IDLE, "restore idle title after 1.5s");
        expect(label.display(TileFeedback.OFF, 2500).label.equals("个人热点"), "same off state stays on idle title");
        expect(label.display(pending, 2600) == pending && label.remaining(2600) == 0, "new transition supersedes timer");
        expect(label.display(TileFeedback.UNKNOWN, 2700) == TileFeedback.UNKNOWN, "unknown cannot show verified off");
        expect(label.display(TileFeedback.OFF, 2800) == TileFeedback.OFF && label.remaining(2800) == 1500, "new verified off restores confirmation");

        TileFeedback.Attempts requests = new TileFeedback.Attempts();
        long beforeUnlock = requests.current();
        expect(requests.accept(beforeUnlock, false), "accept first tap");
        expect(!requests.accept(requests.current(), true), "ignore duplicate during bind or transition");
        expect(!requests.accept(beforeUnlock, false), "reject late duplicate unlock callback after settle");
        expect(requests.accept(requests.current(), false), "accept an intentional retry");

        TileFeedback.ReadOrder reads = new TileFeedback.ReadOrder();
        long poll = reads.next(), completion = reads.next();
        expect(!reads.current(poll) && reads.current(completion), "completion supersedes periodic probe");
        reads.next(); // next tap or listening lifecycle
        expect(!reads.current(completion), "prior completion cannot undo new transition");

        TileFeedback failed = TileFeedback.failed("未获 root 授权");
        expect(failed.kind == TileFeedback.Kind.FAILURE && failed.label.contains("失败"), "failure visible without subtitle");
        expect(failed.detail.contains("root"), "specific reason retained");
        TileFeedback.FailureNotice f = new TileFeedback.FailureNotice();
        expect(f.observe(1, failed.detail, 100) && f.visible(100), "notify immediately without probing");
        expect(!f.observe(1, failed.detail, 7900) && f.visible(7900), "do not repeat toast");
        expect(!f.visible(8100) && !f.observe(1, failed.detail, 8200), "old failure does not mask verified status forever");
        expect(f.observe(2, failed.detail, 8300) && f.visible(8300), "same reason after fresh attempt shown again");
        System.out.println("PASS " + checks + " tile feedback checks");
    }
}
