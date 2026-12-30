package com.vahid.proxyapp;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * DFT (v1.31): original, independent hardening layer inspired by
 * the DNS-over-HTTPS-to-TCP concept. It is NOT a server and gives
 * no foreign exit by itself; it only sends real cover traffic
 * (UDP DNS queries, HTTP(S) requests toward a manual target and
 * DoH queries) in parallel with the Xray connection, on protected
 * sockets outside the TUN. Default OFF: with DFT off, the proven
 * v1.24 connection path is completely untouched. No guarantee of
 * bypassing national-net filtering; failures never kill Xray.
 *
 * Pure logic only (no Android APIs) so unit tests cover parsing,
 * defaults, bounds, DNS packet build/parse and report masking.
 */
public final class DftLogic {
    private DftLogic() {}

    // ---------------- providers (verified 2026-12-30) ----------------
    // NextDNS public: UDP 45.90.28.0 / 45.90.30.0,
    // DoH https://dns.nextdns.io/dns-query (live-checked v1.31).
    // Shecan free: UDP 178.22.122.100 / 185.51.200.2,
    // DoH https://free.shecan.ir/dns-query (provider-documented;
    // build VM cannot reach .ir, measured on-device instead).
    // v1.33 additions = only the best from وحید's PurVPN list
    // screenshots (Shatel/Asiatech 99ms, Quad9 131ms, AdGuard
    // Family 137ms on his network; those numbers are NOT baked
    // in — the app measures real UDP DNS ping itself):
    // Shatel: UDP 85.15.1.14 / 85.15.1.15 (official Shatel
    // guide 04GL165, shatel.ir). No public DoH endpoint found
    // in provider docs -> DoH unavailable, shown honestly.
    // Asiatech: UDP 194.36.174.161 (widely listed; address block
    // owned by Asiatech). No verified secondary and no public
    // DoH endpoint found -> single IP, DoH unavailable.
    // Quad9: UDP 9.9.9.9 / 149.112.112.112,
    // DoH https://dns.quad9.net/dns-query (quad9.net service
    // addresses page).
    // AdGuard Family: UDP 94.140.14.15 / 94.140.15.16,
    // DoH https://family.adguard-dns.com/dns-query
    // (adguard-dns.io known-providers page).
    public static final String PROVIDER_NEXTDNS = "nextdns";
    public static final String PROVIDER_SHECAN = "shecan";
    public static final String PROVIDER_SHATEL = "shatel";
    public static final String PROVIDER_ASIATECH = "asiatech";
    public static final String PROVIDER_QUAD9 = "quad9";
    public static final String PROVIDER_ADGUARD = "adguard";

    /** Display/selection order: best of his screenshots first,
     *  then the two providers already in the app. */
    public static final String[] PROVIDERS = {
            PROVIDER_SHATEL, PROVIDER_ASIATECH, PROVIDER_QUAD9,
            PROVIDER_ADGUARD, PROVIDER_NEXTDNS, PROVIDER_SHECAN};

    public static boolean isProvider(String provider) {
        if (provider == null) return false;
        for (String p : PROVIDERS) if (p.equals(provider)) return true;
        return false;
    }

    public static String providerLabel(String provider) {
        if (PROVIDER_SHECAN.equals(provider)) return "شکن";
        if (PROVIDER_SHATEL.equals(provider)) return "شاتل";
        if (PROVIDER_ASIATECH.equals(provider)) return "آسیاتک";
        if (PROVIDER_QUAD9.equals(provider)) return "Quad9";
        if (PROVIDER_ADGUARD.equals(provider)) return "AdGuard Family";
        return "NextDNS";
    }

    public static String[] providerUdpIps(String provider) {
        if (PROVIDER_SHECAN.equals(provider))
            return new String[]{"178.22.122.100", "185.51.200.2"};
        if (PROVIDER_SHATEL.equals(provider))
            return new String[]{"85.15.1.14", "85.15.1.15"};
        if (PROVIDER_ASIATECH.equals(provider))
            return new String[]{"194.36.174.161"};
        if (PROVIDER_QUAD9.equals(provider))
            return new String[]{"9.9.9.9", "149.112.112.112"};
        if (PROVIDER_ADGUARD.equals(provider))
            return new String[]{"94.140.14.15", "94.140.15.16"};
        return new String[]{"45.90.28.0", "45.90.30.0"};
    }

    /** DoH host, or null when the provider publishes none
     *  (Shatel/Asiatech): DoH mode then reports unavailable
     *  instead of inventing an endpoint. */
    public static String providerDohHost(String provider) {
        if (PROVIDER_SHECAN.equals(provider)) return "free.shecan.ir";
        if (PROVIDER_QUAD9.equals(provider)) return "dns.quad9.net";
        if (PROVIDER_ADGUARD.equals(provider))
            return "family.adguard-dns.com";
        if (PROVIDER_SHATEL.equals(provider)
                || PROVIDER_ASIATECH.equals(provider)) return null;
        return "dns.nextdns.io";
    }

    public static boolean providerHasDoh(String provider) {
        return providerDohHost(provider) != null;
    }

    public static String providerDohUrl(String provider) {
        String host = providerDohHost(provider);
        return host == null ? null : "https://" + host + "/dns-query";
    }

    public static final String[] KEYS = {
            "dft_active", "dft_use_host", "dft_manual_ip", "dft_target",
            "dft_udp", "dft_doh", "dft_http", "dft_provider",
            "dft_force", "dft_pulse"};

    // ---------------- settings ----------------
    public static final class Settings {
        public boolean active = false;      // default OFF (promised)
        public boolean useHost = false;     // preview: off
        public boolean manualIp = true;     // preview: on
        public String target = "nic.ir:443";
        public boolean udp = true;          // preview: on
        public boolean doh = false;         // preview: off
        public boolean http = true;         // preview: on
        public String provider = PROVIDER_NEXTDNS;
        public int force = 20;              // نیرو 1..25
        public int pulse = 50;              // پالس 1..100

        public Settings copy() {
            Settings s = new Settings();
            s.active = active; s.useHost = useHost;
            s.manualIp = manualIp; s.target = target;
            s.udp = udp; s.doh = doh; s.http = http;
            s.provider = provider; s.force = force; s.pulse = pulse;
            return s;
        }

        /** Effective cover target host:port. Manual IP off means
         *  the selected DNS provider's DoH endpoint is the target. */
        public Target effectiveTarget() {
            if (manualIp) return parseTarget(target);
            String dohHost = providerDohHost(provider);
            return new Target(dohHost != null ? dohHost
                    : providerUdpIps(provider)[0], 443);
        }

        /** v1.32: hostname sent as TLS SNI and HTTP Host. Always
         *  present (shared vhosts give no HTTP response without
         *  SNI/Host — device evidence v1.31). Use Host ON forces
         *  the manual target host even when IP دستی is off and the
         *  provider endpoint is the connection target; OFF uses
         *  the effective target host. */
        public String nameHost() {
            if (useHost) {
                Target manual = parseTarget(target);
                if (manual != null) return manual.host;
            }
            Target t = effectiveTarget();
            return t != null ? t.host : "nic.ir";
        }

        /** Host header value: nameHost, plus the connection port
         *  when it is not a standard HTTP/HTTPS port. */
        public String hostHeader() {
            Target t = effectiveTarget();
            int port = t != null ? t.port : 443;
            return (port == 443 || port == 80)
                    ? nameHost() : nameHost() + ":" + port;
        }

        public List<String> enabledModes() {
            List<String> m = new ArrayList<>();
            if (udp) m.add("UDP");
            if (doh) m.add("DoH");
            if (http) m.add("HTTP");
            return m;
        }

        public Map<String, String> toMap() {
            Map<String, String> m = new LinkedHashMap<>();
            m.put("dft_active", bool(active));
            m.put("dft_use_host", bool(useHost));
            m.put("dft_manual_ip", bool(manualIp));
            m.put("dft_target", target == null ? "" : target);
            m.put("dft_udp", bool(udp));
            m.put("dft_doh", bool(doh));
            m.put("dft_http", bool(http));
            m.put("dft_provider", provider);
            m.put("dft_force", String.valueOf(clampForce(force)));
            m.put("dft_pulse", String.valueOf(clampPulse(pulse)));
            return m;
        }

        public static Settings fromMap(Map<String, String> m) {
            Settings s = new Settings();
            if (m == null) return s;
            s.active = parseBool(m.get("dft_active"), s.active);
            s.useHost = parseBool(m.get("dft_use_host"), s.useHost);
            s.manualIp = parseBool(m.get("dft_manual_ip"), s.manualIp);
            String t = m.get("dft_target");
            if (t != null && parseTarget(t) != null) s.target = t.trim();
            s.udp = parseBool(m.get("dft_udp"), s.udp);
            s.doh = parseBool(m.get("dft_doh"), s.doh);
            s.http = parseBool(m.get("dft_http"), s.http);
            String p = m.get("dft_provider");
            // v1.33: any known provider; old nextdns/shecan
            // selections migrate unchanged, unknown -> default.
            if (isProvider(p)) s.provider = p;
            s.force = clampForce(parseInt(m.get("dft_force"), s.force));
            s.pulse = clampPulse(parseInt(m.get("dft_pulse"), s.pulse));
            return s;
        }

        private static String bool(boolean b) { return b ? "1" : "0"; }
        private static boolean parseBool(String v, boolean dflt) {
            if (v == null) return dflt;
            return "1".equals(v) || "true".equalsIgnoreCase(v);
        }
        private static int parseInt(String v, int dflt) {
            try { return Integer.parseInt(v.trim()); }
            catch (Throwable e) { return dflt; }
        }
    }

    public static int clampForce(int v) {
        return Math.max(1, Math.min(25, v));
    }

    public static int clampPulse(int v) {
        return Math.max(1, Math.min(100, v));
    }

    // Cover-traffic shaping with hard caps (volume/battery sane):
    // نیرو -> requests per burst per mode (1..6) and pad bytes.
    // پالس -> interval between bursts (1s..~6s); 50 -> 3.5s.
    public static int burstCount(int force) {
        return Math.max(1, Math.min(6, (clampForce(force) + 3) / 4));
    }

    public static int padBytes(int force) {
        return Math.min(400, clampForce(force) * 16);
    }

    public static long intervalMs(int pulse) {
        return Math.max(1000L, 6000L - clampPulse(pulse) * 50L);
    }

    // ---------------- target parsing ----------------
    public static final class Target {
        public final String host;
        public final int port;
        public Target(String host, int port) {
            this.host = host; this.port = port;
        }
        @Override public String toString() { return host + ":" + port; }
    }

    /** Parse "host:port" (port optional, default 443). Returns
     *  null for anything invalid: spaces, scheme, path, bad port,
     *  empty labels, leading/trailing dot or hyphen labels. */
    public static Target parseTarget(String raw) {
        if (raw == null) return null;
        String s = raw.trim();
        if (s.isEmpty() || s.length() > 260) return null;
        if (s.contains("://") || s.contains("/") || s.contains(" ")
                || s.contains("\t") || s.contains("@")) return null;
        String host = s;
        int port = 443;
        int colon = s.lastIndexOf(':');
        if (colon >= 0) {
            host = s.substring(0, colon);
            String ps = s.substring(colon + 1);
            if (ps.isEmpty() || ps.length() > 5) return null;
            for (int i = 0; i < ps.length(); i++)
                if (!Character.isDigit(ps.charAt(i))) return null;
            try { port = Integer.parseInt(ps); }
            catch (NumberFormatException e) { return null; }
            if (port < 1 || port > 65535) return null;
        }
        if (host.isEmpty() || host.length() > 253) return null;
        if (host.startsWith(".") || host.endsWith(".")
                || host.contains("..")) return null;
        String[] labels = host.split("\\.");
        for (String label : labels) {
            if (label.isEmpty() || label.length() > 63) return null;
            if (label.startsWith("-") || label.endsWith("-")) return null;
            for (int i = 0; i < label.length(); i++) {
                char c = label.charAt(i);
                boolean ok = (c >= 'a' && c <= 'z')
                        || (c >= 'A' && c <= 'Z')
                        || (c >= '0' && c <= '9') || c == '-';
                if (!ok) return null;
            }
        }
        return new Target(host.toLowerCase(Locale.US), port);
    }

    public static boolean isIpLiteral(String host) {
        if (host == null) return false;
        String[] parts = host.split("\\.");
        if (parts.length != 4) return false;
        for (String p : parts) {
            if (p.isEmpty() || p.length() > 3) return false;
            for (int i = 0; i < p.length(); i++)
                if (!Character.isDigit(p.charAt(i))) return false;
            int v = Integer.parseInt(p);
            if (v > 255) return false;
        }
        return true;
    }

    // ---------------- DNS wire format ----------------
    /** Build a plain A-record query. Name must be a valid host. */
    public static byte[] buildDnsQuery(String name, int id) {
        Target t = parseTarget(name);
        if (t == null) return null;
        String[] labels = t.host.split("\\.");
        int len = 12 + 1 + 4;
        for (String l : labels) len += 1 + l.length();
        byte[] q = new byte[len];
        q[0] = (byte) (id >> 8); q[1] = (byte) id;
        q[2] = 0x01; q[3] = 0x00;              // RD
        q[4] = 0; q[5] = 1;                    // QDCOUNT=1
        int o = 12;
        for (String l : labels) {
            byte[] b = l.getBytes(StandardCharsets.US_ASCII);
            q[o++] = (byte) b.length;
            System.arraycopy(b, 0, q, o, b.length);
            o += b.length;
        }
        q[o++] = 0;
        q[o++] = 0; q[o++] = 1;                // QTYPE A
        q[o++] = 0; q[o] = 1;                  // QCLASS IN
        return q;
    }

    /** Validate a DNS response: matching id, QR set, rcode.
     *  Returns rcode (0 = ok) or -1 when not a valid response. */
    public static int dnsResponseRcode(byte[] resp, int len, int id) {
        if (resp == null || len < 12 || resp.length < len) return -1;
        int rid = ((resp[0] & 0xFF) << 8) | (resp[1] & 0xFF);
        if (rid != (id & 0xFFFF)) return -1;
        if ((resp[2] & 0x80) == 0) return -1;  // QR must be set
        return resp[3] & 0x0F;
    }

    public static int dnsAnswerCount(byte[] resp, int len) {
        if (resp == null || len < 12) return -1;
        return ((resp[6] & 0xFF) << 8) | (resp[7] & 0xFF);
    }

    /** base64url without padding (RFC 8484 GET parameter). */
    public static String base64Url(byte[] data) {
        char[] alpha = ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                + "abcdefghijklmnopqrstuvwxyz0123456789-_").toCharArray();
        StringBuilder b = new StringBuilder();
        int i = 0;
        while (i + 3 <= data.length) {
            int v = ((data[i] & 0xFF) << 16)
                    | ((data[i + 1] & 0xFF) << 8) | (data[i + 2] & 0xFF);
            b.append(alpha[(v >> 18) & 63]).append(alpha[(v >> 12) & 63])
             .append(alpha[(v >> 6) & 63]).append(alpha[v & 63]);
            i += 3;
        }
        int rem = data.length - i;
        if (rem == 1) {
            int v = (data[i] & 0xFF) << 16;
            b.append(alpha[(v >> 18) & 63]).append(alpha[(v >> 12) & 63]);
        } else if (rem == 2) {
            int v = ((data[i] & 0xFF) << 16) | ((data[i + 1] & 0xFF) << 8);
            b.append(alpha[(v >> 18) & 63]).append(alpha[(v >> 12) & 63])
             .append(alpha[(v >> 6) & 63]);
        }
        return b.toString();
    }

    // ---------------- report ----------------
    /** Short masked DFT report lines. Only the DFT target the user
     *  typed is shown; no config hosts/secrets ever enter here. */
    public static String reportLines(Settings s,
                                     long udpSent, long udpOk, long udpFail,
                                     long httpSent, long httpOk, long httpFail,
                                     long dohSent, long dohOk, long dohFail,
                                     String lastErrorType) {
        StringBuilder b = new StringBuilder();
        b.append("DFT: ").append(s.active ? "فعال" : "خاموش")
         .append(" | حالت‌ها: ")
         .append(s.enabledModes().isEmpty() ? "—"
                 : String.join("+", s.enabledModes()))
         .append(" | DNS: ").append(providerLabel(s.provider))
         .append(providerHasDoh(s.provider) ? "" : " (بدون DoH)")
         .append(" | مقصد: ").append(s.effectiveTarget())
         .append(" | Use Host: ").append(s.useHost ? "روشن" : "خاموش")
         .append(" | نیرو/پالس: ").append(clampForce(s.force))
         .append("/").append(clampPulse(s.pulse)).append("\n");
        b.append("DFT شمارنده ارسال/موفق/ناموفق: UDP ")
         .append(udpSent).append("/").append(udpOk).append("/")
         .append(udpFail)
         .append(" | HTTP ").append(httpSent).append("/")
         .append(httpOk).append("/").append(httpFail)
         .append(" | DoH ").append(dohSent).append("/")
         .append(dohOk).append("/").append(dohFail)
         .append(" | آخرین خطای DFT: ")
         .append(lastErrorType == null || lastErrorType.isEmpty()
                 ? "—" : maskError(lastErrorType));
        return b.toString();
    }

    /** Error type only: strip IPs/hosts/paths from an exception
     *  description so the creator report stays masked. */
    public static String maskError(String err) {
        if (err == null) return "—";
        String s = err.replaceAll("\\b\\d{1,3}(\\.\\d{1,3}){3}(:\\d+)?\\b",
                "<ip>");
        s = s.replaceAll("\\b([a-zA-Z0-9-]+\\.)+[a-zA-Z]{2,}(:\\d+)?\\b",
                "<host>");
        if (s.length() > 90) s = s.substring(0, 90) + "…";
        return s.trim();
    }
}
