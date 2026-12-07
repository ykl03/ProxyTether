package com.proxyTether.session;

public final class OrdinaryHotspotTest {
    private static int checks;
    private static void expect(boolean value) {
        if (!value) throw new AssertionError("Ordinary hotspot check " + (checks + 1));
        checks++;
    }

    private static String dump(String rows) {
        return "Historical wlan2 - TetheredState - lastError = 0\n  Tether state:\n"
                + rows + "    Upstream wanted: false\n  Hardware offload:\n";
    }

    public static void main(String[] args) {
        expect(OrdinaryHotspot.mode(null) == OrdinaryHotspot.Mode.UNKNOWN);
        expect(OrdinaryHotspot.mode("  Tether state:\n") == OrdinaryHotspot.Mode.UNKNOWN);
        expect(OrdinaryHotspot.mode(dump("")) == OrdinaryHotspot.Mode.OFF);
        expect(OrdinaryHotspot.mode(dump("    wlan2 - TetheredState - lastError = 0\n")) == OrdinaryHotspot.Mode.ORDINARY);
        expect(OrdinaryHotspot.mode(dump("    ap_br_wlan2 - TetheredState - lastError = 0\n")) == OrdinaryHotspot.Mode.ORDINARY);
        expect(OrdinaryHotspot.mode(dump("    wlan2 - LocalHotspotState - lastError = 0\n")) == OrdinaryHotspot.Mode.UNKNOWN);
        expect(OrdinaryHotspot.mode(dump("    rndis0 - TetheredState - lastError = 0\n")) == OrdinaryHotspot.Mode.UNKNOWN);
        expect(OrdinaryHotspot.mode(dump("    wlan2 - TetheredState - lastError = 5\n")) == OrdinaryHotspot.Mode.UNKNOWN);
        expect(OrdinaryHotspot.mode(dump("    wlan2 - TetheredState - lastError = 0\n    rndis0 - TetheredState - lastError = 0\n")) == OrdinaryHotspot.Mode.UNKNOWN);
        expect(OrdinaryHotspot.valid("Test AP", "12345678"));
        expect(OrdinaryHotspot.valid("Test AP", ""));
        expect(!OrdinaryHotspot.valid("Test AP", "1234567"));
        expect(!OrdinaryHotspot.valid("Test AP\n", "12345678"));
        String start = OrdinaryHotspot.start("Test AP", "12345678");
        expect(start.indexOf("[ \"$vpn_state\" = NONE ]") < start.indexOf("cmd wifi start-softap"));
        expect(start.indexOf("仍有旧共享规则") < start.indexOf("cmd wifi start-softap"));
        expect(!start.contains("cmd wifi stop-softap"));
        expect(!start.contains("disable_ipv6") && !OrdinaryHotspot.stop().contains("disable_ipv6"));
        expect(OrdinaryHotspot.stop().indexOf("is_ordinary || die") < OrdinaryHotspot.stop().indexOf("cmd wifi stop-softap"));
        System.out.println("PASS " + checks + " ordinary hotspot checks");
    }
}
