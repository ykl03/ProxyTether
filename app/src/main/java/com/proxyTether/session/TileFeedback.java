package com.proxyTether.session;

/** Quick Settings presentation, independent of Android and of the service that owns the toggle. */
final class TileFeedback {
    enum Kind { OFF, ON, WORKING, FAILURE }
    final Kind kind;
    final String label, detail;

    private TileFeedback(Kind kind, String label, String detail) {
        this.kind = kind;
        this.label = label;
        this.detail = detail;
    }

    static final TileFeedback PROXY = new TileFeedback(Kind.ON, "代理共享已开", "热点正在共享代理网络");
    static final TileFeedback PAUSED = new TileFeedback(Kind.ON, "代理共享暂停", "热点已开启，等待代理网络恢复");
    static final TileFeedback ORDINARY = new TileFeedback(Kind.ON, "普通热点已开", "热点已开启，未共享代理网络");
    static final TileFeedback OFF = new TileFeedback(Kind.OFF, "热点已关闭", "点按切换热点");
    static final TileFeedback OFF_IDLE = new TileFeedback(Kind.OFF, "个人热点", "热点已关闭，点按开启");
    static final TileFeedback UNKNOWN = new TileFeedback(Kind.OFF, "热点待核实", "无法确认当前热点状态");
    static final TileFeedback RESIDUE = new TileFeedback(Kind.OFF, "共享待清理", "点按关闭并核验旧共享规则");
    static final String SWITCHING = "正在切换热点…";

    static TileFeedback working(String text) {
        return new TileFeedback(Kind.WORKING, text == null || text.isEmpty() ? SWITCHING : text, "请稍候，无需重复点按");
    }

    static TileFeedback failed(String reason) {
        return new TileFeedback(Kind.FAILURE, "热点切换失败", reason == null || reason.isEmpty() ? "请检查热点状态后重试" : reason);
    }

    boolean sameAs(TileFeedback other) {
        return other != null && kind == other.kind && label.equals(other.label) && detail.equals(other.detail);
    }

    /** Start the brief confirmation only on entry to verified OFF, not on every refresh. */
    static final class OffLabel {
        private static final long HOLD_MS = 1_500L;
        private long until = -1L;

        TileFeedback display(TileFeedback state, long now) {
            if (state != OFF) {
                until = -1L;
                return state;
            }
            if (until < 0) until = now + HOLD_MS;
            return now < until ? OFF : OFF_IDLE;
        }

        long remaining(long now) { return Math.max(0L, until - now); }
    }

    /** Main-thread gate. Two unlock callbacks for one original attempt may arrive after it settles. */
    static final class Attempts {
        private long current;
        long current() { return current; }
        boolean accept(long observed, boolean working) {
            if (working || observed != current) return false;
            ++current;
            return true;
        }
    }

    /** A newer read, click or listening lifecycle supersedes all earlier asynchronous reads. */
    static final class ReadOrder {
        private long generation;
        long next() { return ++generation; }
        boolean current(long read) { return read == generation; }
    }

    /** Kept for the process lifetime: rebinding the tile must not replay a toast or restart its timer. */
    static final class FailureNotice {
        private long attempt = -1, until;
        private String reason;
        boolean observe(long id, String text, long now) {
            if (id == attempt && text.equals(reason)) return false;
            attempt = id;
            reason = text;
            until = now + 8_000L;
            return true;
        }
        boolean visible(long now) { return now < until; }
        void clear() { attempt = -1; until = 0; reason = null; }
    }
}
