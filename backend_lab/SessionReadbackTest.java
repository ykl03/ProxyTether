package com.proxyTether.session;

public final class SessionReadbackTest {
    private static final String TAG = "pxt4:0123456789ab";
    private static final String COMMON = "AP=wlan2 VPN=ppp0 SUBNET=10.20.0.0/24 DNS=192.0.2.53 TBL=18399";
    private static final String JOURNAL = "TAG=" + TAG + "\n" + COMMON.replace(' ', '\n');
    private static final String RESULT = "STEP open-gate\nSNAPSHOT TAG=" + TAG + " " + COMMON
            + " APIDX=123\nVPTOK\n";
    private static int checks;

    private static void expect(boolean expected, String journal, String result, String vpn, int ap) {
        if (SessionReadback.committed(journal, result, vpn, ap) != expected) {
            throw new AssertionError("readback check " + checks);
        }
        checks++;
    }

    public static void main(String[] args) {
        expect(true, JOURNAL, RESULT, "ppp0", 123);
        expect(false, JOURNAL, null, "ppp0", 123);
        expect(false, JOURNAL, RESULT.replace("VPTOK", ""), "ppp0", 123);
        expect(false, JOURNAL, RESULT.replace("TAG=" + TAG + " ", ""), "ppp0", 123);
        expect(false, JOURNAL, RESULT.replace(TAG, "pxt4:0123456789ff"), "ppp0", 123);
        expect(false, JOURNAL, RESULT, "ppp1", 123);
        expect(false, JOURNAL, RESULT, null, 123);
        expect(false, JOURNAL, RESULT, "ppp0", 124);
        expect(false, JOURNAL, RESULT, "ppp0", 0);
        expect(false, JOURNAL, RESULT.replace("DNS=192.0.2.53", "DNS=192.0.2.2"), "ppp0", 123);
        expect(false, JOURNAL + "\nAP=wlan2", RESULT, "ppp0", 123);
        expect(false, JOURNAL, RESULT + "VPTFAIL aborted\n", "ppp0", 123);
        System.out.println("PASS " + checks + " session readback checks");
    }
}
