package com.vahid.proxyapp;

/** Pure TUN packet logic (checksums, seq compare). Unit-tested. */
final class TunLogic {
    private TunLogic() {}

    // v1.33 MTU SETTINGS: TUN MTU only (not the phone's own
    // network MTU). Default 1400 = previous hardcoded value, so
    // behavior is unchanged until وحید changes it.
    static final int MTU_DEFAULT = 1400;
    static final int MTU_MIN = 576;
    static final int MTU_MAX = 1500;
    static final int[] MTU_PRESETS = {1280, 1350, 1400, 1450, 1500};

    static boolean validMtu(int mtu) {
        return mtu >= MTU_MIN && mtu <= MTU_MAX;
    }

    /** Stored value -> usable MTU; anything invalid -> default. */
    static int sanitizeMtu(int stored) {
        return validMtu(stored) ? stored : MTU_DEFAULT;
    }

    /** Custom field text -> MTU, or -1 when invalid. */
    static int parseMtu(String raw) {
        if (raw == null) return -1;
        String t = raw.trim();
        if (t.isEmpty() || t.length() > 4) return -1;
        for (int i = 0; i < t.length(); i++)
            if (!Character.isDigit(t.charAt(i))) return -1;
        int v = Integer.parseInt(t);
        return validMtu(v) ? v : -1;
    }

    static int checksum(byte[] buf, int off, int len) {
        long sum = 0;
        int i = off;
        int end = off + len;
        while (i + 1 < end) {
            sum += ((buf[i] & 0xFF) << 8) | (buf[i + 1] & 0xFF);
            i += 2;
        }
        if (i < end) sum += (buf[i] & 0xFF) << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (int) (~sum & 0xFFFF);
    }

    static int transportChecksum(byte[] srcIp, byte[] dstIp, int protocol,
                                 byte[] buf, int off, int len) {
        long sum = 0;
        // Pseudo-header addresses: 4 bytes (IPv4) or 16 (IPv6).
        for (int i = 0; i + 1 < srcIp.length; i += 2)
            sum += ((srcIp[i] & 0xFF) << 8) | (srcIp[i + 1] & 0xFF);
        for (int i = 0; i + 1 < dstIp.length; i += 2)
            sum += ((dstIp[i] & 0xFF) << 8) | (dstIp[i + 1] & 0xFF);
        sum += protocol;
        sum += len;
        int i = off, end = off + len;
        while (i + 1 < end) {
            sum += ((buf[i] & 0xFF) << 8) | (buf[i + 1] & 0xFF);
            i += 2;
        }
        if (i < end) sum += (buf[i] & 0xFF) << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        int r = (int) (~sum & 0xFFFF);
        return r == 0 ? 0xFFFF : r;
    }

    /**
     * v1.19/v1.22: Xray mode is IPv4-only (like the proven
     * net-bond v1.18 TUN). The TUN also captures IPv6 so it
     * cannot bypass the VPN; IPv6 TCP flows would go to the
     * SOCKS inbound and the server may not relay them, so apps
     * hung with ping OK but no output. RST IPv6 fast so apps
     * fall back to IPv4 immediately.
     */
    static boolean rejectIpv6Tcp(int dstLen) {
        return dstLen == 16;
    }

    /**
     * v1.20: flow pool size. tcpConnect/udpRun block for the life
     * of a flow, and ThreadPoolExecutor never grows past core size
     * while its queue has room -- core 8 + queue 128 meant only 8
     * flows ever ran and the rest sat in the queue (report
     * v1.19). Core must equal max.
     */
    static final int FLOW_POOL_THREADS = 128; // v1.23: peak TCP 148 in v1.22 report; 64 threads + queue starved flows

    /**
     * v1.21 (restore early behaviour + DNS 40/4): in the early
     * sing-box builds the core owned TUN/DNS and apps just worked.
     * The hand forwarder later shared ONE 64-thread pool between
     * TCP and UDP and held every DNS query as a UDP flow for 60 s:
     * peak UDP hit the 128 cap, DNS queries were dropped at the
     * cap / queued behind long-lived flows, and only 4 of 40 DNS
     * queries were answered (report v1.20, VLESS ping 269 ms but
     * no output). DNS is now one-shot on its own pool with retry
     * across every underlying resolver, and TCP/UDP pools are
     * separate so UDP can never starve TCP.
     */
    static final int UDP_POOL_THREADS = 32;
    static final int DNS_POOL_THREADS = 32; // v1.24: burst headroom
    static final int DNS_TIMEOUT_MS = 1200;
    static final int DNS_ROUNDS = 2;
    static final int UDP_FLOW_TIMEOUT_MS = 20000;

    /** Total DNS send attempts for a resolver list (retry rounds). */
    static int dnsAttempts(int servers) {
        return servers <= 0 ? 1 : servers * DNS_ROUNDS;
    }

    /**
     * v1.24: DNS cache key = qname labels + qtype/qclass from the
     * question section; null when unparseable. ID is excluded so
     * repeats with a new ID still hit the cache.
     */
    static String dnsCacheKey(byte[] q) {
        if (q == null || q.length < 17) return null;
        int qd = ((q[4] & 0xFF) << 8) | (q[5] & 0xFF);
        if (qd != 1) return null;
        StringBuilder b = new StringBuilder();
        int i = 12;
        while (i < q.length) {
            int len = q[i] & 0xFF;
            if (len == 0) { i++; break; }
            if ((len & 0xC0) != 0 || i + 1 + len > q.length) return null;
            if (b.length() > 0) b.append('.');
            for (int j = 0; j < len; j++)
                b.append(Character.toLowerCase((char) (q[i + 1 + j] & 0xFF)));
            i += 1 + len;
        }
        if (i + 4 > q.length) return null;
        int qtype = ((q[i] & 0xFF) << 8) | (q[i + 1] & 0xFF);
        int qclass = ((q[i + 2] & 0xFF) << 8) | (q[i + 3] & 0xFF);
        return b + "/" + qtype + "/" + qclass;
    }

    /** Copy of a cached DNS response carrying the query's ID. */
    static byte[] dnsWithId(byte[] resp, byte[] query) {
        if (resp == null || query == null
                || resp.length < 2 || query.length < 2) return null;
        byte[] out = resp.clone();
        out[0] = query[0]; out[1] = query[1];
        return out;
    }

    static boolean seqBefore(long a, long b) {
        return (int) (a - b) < 0;
    }

    /**
     * v1.28: tiny JSON string-field reader for the geoip reply
     * (country_code / country). Pure, unit-tested; returns ""
     * when absent. Never used for secrets.
     */
    static String geoField(String json, String key) {
        if (json == null || key == null) return "";
        String pat = "\"" + key + "\"";
        int i = json.indexOf(pat);
        if (i < 0) return "";
        int colon = json.indexOf(':', i + pat.length());
        if (colon < 0) return "";
        int q1 = json.indexOf('"', colon + 1);
        if (q1 < 0) return "";
        StringBuilder out = new StringBuilder();
        for (int j = q1 + 1; j < json.length(); j++) {
            char ch = json.charAt(j);
            if (ch == '\\' && j + 1 < json.length()) {
                out.append(json.charAt(++j));
            } else if (ch == '"') {
                return out.toString().trim();
            } else {
                out.append(ch);
            }
        }
        return "";
    }
}
