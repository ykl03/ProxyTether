package com.proxyTether.hook;

public final class TileCompletionPolicyTest {
    private static void expect(boolean yes) { if (!yes) throw new AssertionError(); }
    public static void main(String[] args) {
        String id = "0123456789abcdef0123456789abcdef";
        expect(id.equals(TileCompletionPolicy.operation("pxt:" + id, "pxt:")));
        expect(id.equals(TileCompletionPolicy.operation("pxt-lab-" + id, "pxt-lab-")));
        expect(TileCompletionPolicy.operation("pxt:" + id + "a", "pxt:") == null);
        expect(TileCompletionPolicy.operation("pxt-lab-" + id, "pxt:") == null);
        expect(TileCompletionPolicy.operation("pxt:" + id.substring(1) + "G", "pxt:") == null);
        expect(TileCompletionPolicy.match("正在开启共享…", "代理共享已开启", 2500).active);
        expect(TileCompletionPolicy.match("正在关闭并清理…", "热点已关闭", 2500).off);
        TileCompletionPolicy.Result retained = TileCompletionPolicy.match("正在关闭并清理…", "普通热点已开启", 2500);
        expect(retained.active && !retained.off);
        expect(TileCompletionPolicy.match("正在关闭并清理…", "代理共享已开启", 2500) == null);
        expect(TileCompletionPolicy.match("正在开启共享…", "热点已关闭", 2500) == null);
        expect(TileCompletionPolicy.match("个人热点", "代理共享已开启", 2500) == null);
        expect(TileCompletionPolicy.match("正在切换热点…", "unrelated", 2500) == null);
        expect(TileCompletionPolicy.match("正在切换热点…", "代理共享已开启", -1) == null);
        expect(TileCompletionPolicy.match("正在切换热点…", "代理共享已开启", 120001) == null);
        expect(!TileCompletionPolicy.match("正在切换热点…", "结果待核实，请查看磁贴或应用", 2500).active);
        System.out.println("PASS SystemUI receipt and display policy (15 checks)");
    }
}
