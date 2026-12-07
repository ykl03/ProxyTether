package com.proxyTether.session;

import java.util.HashMap;
import java.util.Map;

/** Read-only UI evidence. A journal or a successful old run is not a live session. */
final class SessionReadback {
    private SessionReadback() { }

    static boolean committed(String journal, String output, String currentVpn, int currentApIndex) {
        if (journal == null || output == null || currentVpn == null || currentApIndex <= 0) return false;
        Map<String, String> state = fields(journal.trim().split("\\s+"));
        String[] lines = output.trim().split("\\r?\\n");
        if (state == null || lines.length < 2 || !"VPTOK".equals(lines[lines.length - 1])) return false;
        String snapshot = lines[lines.length - 2];
        if (!snapshot.startsWith("SNAPSHOT ")) return false;
        Map<String, String> result = fields(snapshot.substring(9).split("\\s+"));
        if (result == null) return false;
        String tag = state.get("TAG"), ap = state.get("AP");
        if (tag == null || !tag.matches("pxt4:[a-f0-9]{12}") || !tag.equals(result.get("TAG"))
                || ap == null || !ap.matches("[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
                || !currentVpn.equals(state.get("VPN"))
                || !Integer.toString(currentApIndex).equals(result.get("APIDX"))) return false;
        for (String key : new String[]{"AP", "VPN", "SUBNET", "DNS", "TBL"}) {
            String value = state.get(key);
            if (value == null || !value.equals(result.get(key))) return false;
        }
        return true;
    }

    private static Map<String, String> fields(String[] tokens) {
        Map<String, String> result = new HashMap<>();
        for (String token : tokens) {
            int split = token.indexOf('=');
            if (split <= 0 || split == token.length() - 1
                    || result.put(token.substring(0, split), token.substring(split + 1)) != null) return null;
        }
        return result;
    }
}
