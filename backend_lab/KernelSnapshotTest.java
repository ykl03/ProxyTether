package com.proxyTether.session;

public final class KernelSnapshotTest {
    private static int checks;
    private static final String BEFORE = "Tethering:\n  Tether state:\n    Upstream wanted: false\n"
            + "    Current upstream interface(s): null\n";
    private static final String AFTER = "  Hardware offload:\n    Offload disabled\n  Log:\n"
            + "    2026 - [ap_br_wlan2] TetheredState got CMD_TETHER_CONNECTION_CHANGED\n";
    private static void ok(boolean result) { if (!result) throw new AssertionError("check " + checks); ++checks; }
    private static void reject(String tether) {
        try { KernelSnapshot.liveHotspotIface(tether); throw new AssertionError("Accepted bad state"); }
        catch (IllegalStateException expected) { ++checks; }
    }
    public static void main(String[] args) {
        String idle=BEFORE+AFTER;
        ok(KernelSnapshot.liveHotspotIface(idle)==null);
        String local=BEFORE+"    wlan2 - LocalHotspotState - lastError = 0\n"+AFTER;
        String global=BEFORE+"    ap_br_wlan2 - TetheredState - lastError = 0\n"+AFTER;
        ok("wlan2".equals(KernelSnapshot.liveHotspotIface(local)));
        ok("ap_br_wlan2".equals(KernelSnapshot.liveHotspotIface(global)));
        var parsed=KernelSnapshot.hotspot(local,"123: wlan2    inet 10.31.27.58/24 brd 10.31.27.255 scope global wlan2\n");
        ok(parsed!=null && parsed.localOnly && parsed.subnet.equals("10.31.27.0/24") && parsed.gateway.equals("10.31.27.58"));
        parsed=KernelSnapshot.hotspot(global,"123: ap_br_wlan2 inet 192.168.43.1/24 scope global ap_br_wlan2\n");
        ok(parsed!=null && !parsed.localOnly && parsed.subnet.equals("192.168.43.0/24"));
        reject("garbage");reject(BEFORE);reject(BEFORE+"    usb0 - TetheredState - lastError = 0\n"+AFTER);
        reject(BEFORE+"    wlan2 - LocalHotspotState - lastError = 1\n"+AFTER);
        reject(BEFORE+"    wlan2 - LocalHotspotState - lastError = 0\n    ap_br_wlan2 - TetheredState - lastError = 0\n"+AFTER);
        try { KernelSnapshot.hotspot(local,"123: wlan2 inet 10.31.27.58/24\n123: wlan2 inet 10.31.27.59/24\n");throw new AssertionError("Ambiguous address"); }
        catch (IllegalStateException expected) { ++checks; }
        System.out.println("PASS "+checks+" live tether parser checks");
    }
}
