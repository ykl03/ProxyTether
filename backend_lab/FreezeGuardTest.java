package com.proxyTether.session;

/**
 * Offline checks for the freezer-aware wait budget.
 *
 * <p>On PD2520 OriginOS freezes the app process ({@code cgroup.freeze=1}) with
 * {@code persist.vivo.support.freeze_fgapp=true}, so a plain wall-clock deadline expired while the
 * worker was suspended and every transition failed with a timeout that never ran. These cases pin
 * the distinction the guard must make: a freezer pause is credited back, ordinary slowness is not.
 */
public final class FreezeGuardTest {
    private static int checks;

    private static void ok(boolean result, String what) {
        if (!result) throw new AssertionError("check " + checks + ": " + what);
        ++checks;
    }

    public static void main(String[] args) {
        // Simple manual clock so every scenario is deterministic.
        final long[] now = {1_000L};

        FreezeGuard g = new FreezeGuard(18_000L, () -> now[0]);
        ok(g.remaining() == 18_000L, "full budget at start");
        ok(!g.expired(), "not expired at start");

        // Normal poll: slept 400 as asked. No credit, budget decreases.
        now[0] += 400;
        ok(!g.accountSleep(400, 400), "a normal sleep is not a freeze");
        ok(g.remaining() == 17_600L, "normal sleep consumes budget: " + g.remaining());
        ok(g.creditedMs() == 0L, "nothing credited yet");

        // Scheduling jitter just above the request must not be credited.
        now[0] += 500;
        ok(!g.accountSleep(400, 500), "small jitter is not a freeze");
        ok(g.creditedMs() == 0L, "jitter credited nothing");

        // A real freeze: asked for 400 ms, the clock advanced 60 s.
        now[0] += 60_000;
        ok(g.accountSleep(400, 60_000), "a long overrun is treated as a freeze");
        ok(g.creditedMs() == 59_600L, "the excess is credited back: " + g.creditedMs());
        // deadline was 19_000; the 59_600 ms pause pushes it to 78_600.
        // now is 61_900, so 16_700 remains: the pause cost nothing beyond the 400 ms slot.
        ok(g.remaining() == 16_700L, "budget restored after the pause: " + g.remaining());

        // Several freezes must not drain the budget. Each round costs only its two 400 ms slots
        // (one normal poll, one poll whose overrun is credited), so 3 rounds cost 2_400 ms.
        for (int i = 0; i < 3; i++) {
            now[0] += 400;
            g.accountSleep(400, 400);
            now[0] += 120_000;
            ok(g.accountSleep(400, 120_000), "repeated freeze credited, round " + i);
        }
        ok(g.remaining() == 14_300L, "budget survives repeated freezes: " + g.remaining());

        // Genuine waiting with no progress still expires: the guard is not an infinite pass.
        FreezeGuard slow = new FreezeGuard(1_000L, () -> now[0]);
        int polls = 0;
        while (!slow.expired() && polls < 100) {
            now[0] += 400;
            slow.accountSleep(400, 400);
            ++polls;
        }
        ok(polls <= 4 && slow.expired(), "true timeout still occurs after " + polls + " polls");
        ok(slow.remaining() == 0L, "remaining clamps at zero");

        // Remaining never goes negative even if the deadline is far behind.
        now[0] += 1_000_000;
        ok(slow.remaining() == 0L, "remaining is clamped, not negative");

        // Argument validation.
        for (long bad : new long[]{0L, -1L, Long.MIN_VALUE}) {
            try { new FreezeGuard(bad, () -> now[0]); throw new AssertionError("bad budget accepted"); }
            catch (IllegalArgumentException expected) { ++checks; }
        }
        FreezeGuard q = new FreezeGuard(1_000L, () -> now[0]);
        for (long[] bad : new long[][]{{-1, 400}, {400, -1}}) {
            try { q.accountSleep(bad[0], bad[1]); throw new AssertionError("negative duration accepted"); }
            catch (IllegalArgumentException expected) { ++checks; }
        }

        System.out.println("PASS " + checks + " freezer-aware wait budget checks");
    }
}