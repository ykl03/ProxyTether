package com.proxyTether.session;

import java.util.function.LongSupplier;

/**
 * Wall-clock deadline that does not expire while the process is suspended.
 *
 * <p>OriginOS freezes app processes with {@code cgroup.freeze} (properties
 * {@code persist.vivo.support.cgroup_freeze} and {@code persist.vivo.support.freeze_fgapp} are
 * both true, and a partial wake lock is explicitly marked DISABLED for a frozen uid). A suspended
 * worker performs no work but the clock keeps running, so a plain deadline burns out mid-transaction
 * and the session fails with a timeout that never actually waited.
 *
 * <p>This class answers one question: after a sleep that overran its request by far more than
 * scheduling noise, were we frozen? If so the overrun is credited back to the budget, so the
 * transaction gets its full allowance of <em>executing</em> time. Genuine slowness (a child process
 * that really takes long) is not credited, because the overrun there is small relative to the
 * requested sleep in a polling loop.
 */
public final class FreezeGuard {
    /**
     * A poll sleeps far less than this. An overrun larger than the floor (or three times the
     * requested sleep, whichever is larger) is attributed to a freezer pause rather than to normal
     * scheduling jitter.
     */
    private static final long MIN_GAP_MS = 3_000L;

    private final LongSupplier clock;
    private long deadline;
    private long credited;

    public FreezeGuard(long budgetMs, LongSupplier clock) {
        if (budgetMs <= 0) throw new IllegalArgumentException("Budget must be positive");
        this.clock = clock;
        this.deadline = clock.getAsLong() + budgetMs;
    }

    /** Milliseconds of executing time still available; never negative. */
    public long remaining() {
        long left = deadline - clock.getAsLong();
        return left < 0 ? 0 : left;
    }

    public boolean expired() {
        return clock.getAsLong() >= deadline;
    }

    /**
     * Records one sleep. {@code requestedMs} is what was asked for, {@code actualMs} what the
     * clock advanced. Returns true when the gap was judged to be a freezer pause, in which case
     * the deadline was pushed out by the excess.
     */
    public boolean accountSleep(long requestedMs, long actualMs) {
        if (requestedMs < 0 || actualMs < 0) throw new IllegalArgumentException("Durations must not be negative");
        long excess = actualMs - requestedMs;
        long threshold = Math.max(MIN_GAP_MS, requestedMs * 3);
        if (excess <= threshold) return false;
        deadline += excess;
        credited += excess;
        return true;
    }

    /** Total time credited back so far, for diagnostics. */
    public long creditedMs() {
        return credited;
    }
}