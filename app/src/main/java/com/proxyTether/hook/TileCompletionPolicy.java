package com.proxyTether.hook;

/** Match one live rendering attempt; a delayed notification must not override another action. */
final class TileCompletionPolicy {
    private TileCompletionPolicy() {}
    static final class Result {
        final String label;
        final boolean active, off;
        Result(String label, boolean active, boolean off) { this.label = label; this.active = active; this.off = off; }
    }
    static boolean pending(String label) {
        return "正在切换热点…".equals(label) || "正在开启共享…".equals(label)
                || "代理共享暂停".equals(label)
                || "正在关闭并清理…".equals(label) || "正在开启普通热点…".equals(label)
                || "正在关闭普通热点…".equals(label);
    }
    static String operation(String text, String prefix) {
        if (text == null || !text.startsWith(prefix) || text.length() != prefix.length() + 32) return null;
        String id = text.substring(prefix.length());
        for (int i = 0; i < id.length(); i++) {
            char c = id.charAt(i);
            if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f')) return null;
        }
        return id;
    }
    /** Labels the owner publishes on its own, without waiting for a receipt. */
    static boolean settled(String label) {
        return "个人热点".equals(label) || "热点已关闭".equals(label)
                || "普通热点已开".equals(label) || "代理共享已开".equals(label);
    }

    static Result match(String label, String text, long delta) {
        if (!pending(label) || delta < 0 || delta > 120_000L) return null;
        boolean directionUnknown = "正在切换热点…".equals(label);
        switch (text) {
            case "代理共享已开启":
                return directionUnknown || "正在开启共享…".equals(label) ? new Result("代理共享已开", true, false) : null;
            case "普通热点已开启":
                return directionUnknown || "正在开启普通热点…".equals(label) || "正在关闭并清理…".equals(label)
                        ? new Result("普通热点已开", true, false) : null;
            case "热点已关闭":
                return directionUnknown || "正在关闭并清理…".equals(label) || "正在关闭普通热点…".equals(label)
                        ? new Result("热点已关闭", false, true) : null;
            case "切换未提交，已超时":
                return new Result("切换已超时", false, false);
            case "切换未完成，请查看磁贴或应用":
            case "结果待核实，请查看磁贴或应用":
                return new Result("热点待核实", false, false);
            default: return null;
        }
    }
}
