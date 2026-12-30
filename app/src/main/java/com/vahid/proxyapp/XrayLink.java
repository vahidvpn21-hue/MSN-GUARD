package com.vahid.proxyapp;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Import of the user's own VLESS/VMess share link (or a stored
 * outbound JSON from older versions) into the internal outbound
 * representation that XrayConfig converts to Xray JSON. v1.18:
 * Xray only, sing-box removed. Pure Java so unit tests run on
 * the JVM. No bundled servers/subscriptions; errors never echo
 * the config or its secrets.
 */
final class XrayLink {

    static final String MARKER = "# proxyland-xray\n";

    static final class Parsed {
        String name = "";
        String protocol = "";
        String endpoint = "";      // host:port of first proxy outbound
        String shape = "";         // non-secret config shape for report
        boolean xrayOnlyEncryption = false; // VLESS encryption (Xray only)
        String fullJson = "";      // internal outbound JSON (stored form)
        String storedText = "";    // MARKER + fullJson (persisted)
    }

    static final class ConfigException extends Exception {
        ConfigException(String fa) { super(fa); }
    }

    private XrayLink() { }

    static boolean isStored(String text) {
        return text != null && text.startsWith(MARKER);
    }

    static boolean looksLikeConfig(String text) {
        if (text == null) return false;
        String t = text.trim().toLowerCase(Locale.ROOT);
        return t.startsWith("vless://") || t.startsWith("vmess://")
                || t.startsWith("trojan://") || t.startsWith("ss://")
                || t.startsWith("hysteria2://") || t.startsWith("hy2://")
                || t.startsWith("tuic://") || isStored(text);
    }

    /** Parse stored text (marker + full JSON) back into metadata. */
    static Parsed parseStored(String text) throws ConfigException {
        if (!isStored(text)) throw new ConfigException("کانفیگ ذخیره‌شده معتبر نیست");
        String json = text.substring(MARKER.length());
        Map<String, Object> root = parseJsonObject(json);
        Parsed p = new Parsed();
        p.fullJson = json;
        p.storedText = text;
        fillMeta(p, root);
        return p;
    }

    /**
     * Import user input: share link or single outbound JSON object.
     * Stored configs from older versions keep working (only their
     * outbounds are read).
     */
    static Parsed importInput(String input) throws ConfigException {
        if (input == null) throw new ConfigException("کانفیگی وارد نشده");
        String t = input.trim();
        if (t.isEmpty()) throw new ConfigException("کانفیگی وارد نشده");
        if (isStored(t)) return parseStored(t);
        String lower = t.toLowerCase(Locale.ROOT);
        Map<String, Object> outbound;
        String suggestedName = "";
        if (lower.startsWith("vless://")) {
            LinkParts lp = parseLink(t);
            outbound = vlessOutbound(lp);
            suggestedName = lp.name;
        } else if (lower.startsWith("vmess://")) {
            outbound = vmessOutbound(t);
            suggestedName = str(outbound.remove("_name"));
        } else if (lower.startsWith("trojan://")) {
            LinkParts lp = parseLink(t);
            outbound = trojanOutbound(lp);
            suggestedName = lp.name;
        } else if (lower.startsWith("ss://")) {
            LinkParts lp = parseSsLink(t);
            outbound = ssOutbound(lp);
            suggestedName = lp.name;
        } else if (lower.startsWith("hysteria2://") || lower.startsWith("hy2://")) {
            LinkParts lp = parseLink(t);
            outbound = hysteria2Outbound(lp);
            suggestedName = lp.name;
        } else if (lower.startsWith("tuic://")) {
            LinkParts lp = parseLink(t);
            outbound = tuicOutbound(lp);
            suggestedName = lp.name;
        } else if (t.startsWith("{")) {
            Map<String, Object> root = parseJsonObject(t);
            if (root.containsKey("outbounds") || root.containsKey("endpoints")) {
                return wrapFullConfig(root);
            }
            if (root.containsKey("type") && root.containsKey("server")) {
                outbound = root;
            } else {
                throw new ConfigException(
                        "JSON شناخته نشد؛ باید کانفیگ کامل یا یک outbound داشته باشه");
            }
        } else {
            throw new ConfigException(
                    "فرمت شناخته نشد؛ لینک vless یا vmess بده");
        }
        Map<String, Object> root = baseConfig();
        List<Object> outbounds = new ArrayList<>();
        if (!outbound.containsKey("tag")) outbound.put("tag", "proxy");
        outbounds.add(outbound);
        outbounds.add(directOutbound());
        root.put("outbounds", outbounds);
        Parsed p = finish(root);
        p.name = suggestedName;
        return p;
    }

    private static Parsed wrapFullConfig(Map<String, Object> user)
            throws ConfigException {
        Object obs = user.get("outbounds");
        Object eps = user.get("endpoints");
        boolean hasOut = obs instanceof List && !((List<?>) obs).isEmpty();
        boolean hasEp = eps instanceof List && !((List<?>) eps).isEmpty();
        if (!hasOut && !hasEp) {
            throw new ConfigException("توی JSON هیچ outbound یا endpoint ـی نیست");
        }
        Map<String, Object> root = baseConfig();
        if (hasOut) root.put("outbounds", obs);
        if (hasEp) root.put("endpoints", eps);
        // DNS/route are always ours (v3.3.1): a user route with direct
        // rules or a DNS server without detour made measurement/exit
        // traffic bypass or blackhole while UI claimed «متصل».
        String finalTag = firstProxyTag(root);
        if (finalTag.isEmpty() && !hasEp) {
            throw new ConfigException(
                    "outbound قابل استفاده‌ای پیدا نشد (فقط direct/block هست؟)");
        }
        return finish(root);
    }

    private static Parsed finish(Map<String, Object> root)
            throws ConfigException {
        Parsed p = new Parsed();
        p.fullJson = writeJson(root);
        p.storedText = MARKER + p.fullJson;
        fillMeta(p, root);
        if (p.protocol.isEmpty()) {
            throw new ConfigException("پروتکل کانفیگ مشخص نیست");
        }
        return p;
    }

    private static void fillMeta(Parsed p, Map<String, Object> root) {
        Map<String, Object> first = firstProxyOutbound(root);
        if (first == null) first = firstEndpoint(root);
        if (first != null) {
            p.protocol = str(first.get("type"));
            String server = str(first.get("server"));
            Object port = first.get("server_port");
            if (!server.isEmpty()) {
                p.endpoint = port == null ? server
                        : server + ":" + numToString(port);
            }
            p.shape = shapeOf(first);
            String enc = str(first.get("_xray_encryption"));
            if (enc.isEmpty()) enc = str(first.get("encryption"));
            p.xrayOnlyEncryption = !enc.isEmpty()
                    && !enc.equalsIgnoreCase("none");
        }
    }

    /**
     * v1.12: non-secret shape of the proxy outbound for the maker
     * report (protocol/transport/security/flow/fp/sni presence).
     * Never includes host, UUID, keys or passwords, so the next
     * report shows WHAT kind of config closes after connecting
     * without exposing the config itself.
     */
    @SuppressWarnings("unchecked")
    private static String shapeOf(Map<String, Object> o) {
        StringBuilder sb = new StringBuilder();
        sb.append(str(o.get("type")));
        String transport = "tcp";
        if (o.get("transport") instanceof Map) {
            String t = str(((Map<?, ?>) o.get("transport")).get("type"));
            if (!t.isEmpty()) transport = t;
        }
        sb.append(" | transport=").append(transport);
        String security = "none";
        String sni = "", fp = "", alpn = "";
        String pbk = "", sid = "";
        if (o.get("tls") instanceof Map) {
            Map<String, Object> tls = (Map<String, Object>) o.get("tls");
            security = "tls";
            sni = str(tls.get("server_name"));
            if (tls.get("alpn") instanceof List) {
                StringBuilder ab = new StringBuilder();
                for (Object a : (List<Object>) tls.get("alpn")) {
                    if (ab.length() > 0) ab.append(",");
                    ab.append(str(a));
                }
                alpn = ab.toString();
            }
            if (tls.get("utls") instanceof Map) {
                fp = str(((Map<?, ?>) tls.get("utls")).get("fingerprint"));
            }
            if (tls.get("reality") instanceof Map) {
                security = "reality";
                Map<?, ?> r = (Map<?, ?>) tls.get("reality");
                pbk = str(r.get("public_key"));
                sid = str(r.get("short_id"));
            }
        }
        sb.append(" | security=").append(security);
        String flow = str(o.get("flow"));
        sb.append(" | flow=").append(flow.isEmpty() ? "—" : flow);
        // v1.32: SNI hostname never shown (reports get pasted in
        // chat); presence only. pbk/sid values are never shown,
        // only lengths and decoded size / hex validity.
        sb.append(" | sni=").append(sni.isEmpty() ? "—" : "ثبت‌شده");
        sb.append(" | fp=").append(fp.isEmpty() ? "نه" : fp);
        sb.append(" | alpn=").append(alpn.isEmpty() ? "—" : alpn);
        if (security.equals("reality")) {
            int pbkBytes = -1;
            try {
                String n = normalizePublicKey(pbk);
                pbkBytes = Base64.getUrlDecoder().decode(
                        n + "====".substring(0, (4 - n.length() % 4) % 4)).length;
            } catch (Exception ignored) { }
            sb.append(" | pbk=").append(pbk.isEmpty() ? "نه"
                    : "len" + pbk.length() + "/" + pbkBytes + "B");
            sb.append(" | sid=").append(sid.isEmpty() ? "نه"
                    : "len" + sid.length()
                      + (isValidShortId(sid) ? "/hex" : "/BAD"));
            Object spxLen = o.get("_spx_len");
            sb.append(" | spx=").append(spxLen == null ? "?"
                    : "len" + numToString(spxLen));
        }
        String pe = str(o.get("packet_encoding"));
        if (!pe.isEmpty()) sb.append(" | packet_encoding=").append(pe);
        // v1.16: VLESS encryption presence only (length); the
        // value carries key material and never enters the report.
        String enc = str(o.get("_xray_encryption"));
        if (enc.isEmpty()) enc = str(o.get("encryption"));
        if (!enc.isEmpty() && !enc.equalsIgnoreCase("none")) {
            sb.append(" | encryption=بله(len").append(enc.length())
              .append(",فقط Xray)");
        }
        return sb.toString();
    }

    /** Reality public_key must be raw base64url:
     *  standard base64 (+ / and = padding) from some panels would
     *  fail. Normalize to raw base64url and require 32 bytes. */
    static String normalizePublicKey(String pbk) {
        if (pbk == null) return "";
        String n = pbk.trim().replaceAll("\\s+", "")
                .replace('+', '-').replace('/', '_');
        while (n.endsWith("=")) n = n.substring(0, n.length() - 1);
        return n;
    }

    static boolean isValidPublicKey(String pbk) {
        try {
            String n = normalizePublicKey(pbk);
            if (n.isEmpty() || !n.matches("[A-Za-z0-9_-]+")) return false;
            byte[] b = Base64.getUrlDecoder().decode(
                    n + "====".substring(0, (4 - n.length() % 4) % 4));
            return b.length == 32;
        } catch (Exception e) {
            return false;
        }
    }

    static String normalizeShortId(String sid) {
        if (sid == null) return "";
        String n = sid.trim().toLowerCase(Locale.ROOT);
        if (n.startsWith("0x")) n = n.substring(2);
        return n;
    }

    static boolean isValidShortId(String sid) {
        String n = normalizeShortId(sid);
        return !n.isEmpty() && n.length() <= 16 && n.length() % 2 == 0
                && n.matches("[0-9a-f]+");
    }

    /** Normalize link fingerprints (chrome120 -> chrome).
     *  Unknown -> chrome for reality, else drop. */
    static String normalizeFingerprint(String fp, boolean reality) {
        String f = fp == null ? "" : fp.trim().toLowerCase(Locale.ROOT);
        switch (f) {
            case "chrome": case "firefox": case "edge": case "safari":
            case "360": case "qq": case "ios": case "android":
            case "random": case "randomized":
            case "chrome_psk": case "chrome_psk_shuffle":
            case "chrome_padding_psk_shuffle": case "chrome_pq":
            case "chrome_pq_psk":
                return f;
            default:
                if (f.startsWith("chrome")) return "chrome";
                if (f.startsWith("firefox")) return "firefox";
                if (f.startsWith("safari")) return "safari";
                if (f.startsWith("edge")) return "edge";
                return reality ? "chrome" : "";
        }
    }

    private static boolean isHostname(String h) {
        if (h == null || h.isEmpty() || h.contains(":")) return false;
        return !h.matches("\\d+\\.\\d+\\.\\d+\\.\\d+");
    }

    /**
     * v1.12 repair of stored outbounds (imported by older versions
     * or full JSON): Reality needs a uTLS fingerprint and a server_name; links often
     * omit fp/sni and other clients default fp=chrome and
     * sni=host. Without them the server accepts TCP then closes
     * with download 0. Repair in place so the stored config works
     * without re-import. Only defaults are added, nothing the
     * user set is changed.
     */
    @SuppressWarnings("unchecked")
    private static void repairOutbounds(Map<String, Object> root) {
        for (String key : new String[]{"outbounds", "endpoints"}) {
            for (Map<String, Object> o : mapList(root.get(key))) {
                // v1.18 Xray only: markers (_xray_encryption,
                // _spider_x, _spx_len) are consumed by XrayConfig
                // and must be KEPT here. Only the dead flow marker
                // is dropped.
                o.remove("_flow_none");
                if (!(o.get("tls") instanceof Map)) continue;
                Map<String, Object> tls = (Map<String, Object>) o.get("tls");
                boolean reality = tls.get("reality") instanceof Map;
                String sni = str(tls.get("server_name")).trim()
                        .toLowerCase(Locale.ROOT);
                while (sni.endsWith(".")) sni = sni.substring(0, sni.length() - 1);
                if (!sni.isEmpty()) tls.put("server_name", sni);
                if (sni.isEmpty() && isHostname(str(o.get("server")))) {
                    tls.put("server_name", str(o.get("server")));
                }
                if (reality) {
                    Map<String, Object> r =
                            (Map<String, Object>) tls.get("reality");
                    String pbk = normalizePublicKey(str(r.get("public_key")));
                    if (!pbk.isEmpty()) r.put("public_key", pbk);
                    String sid = normalizeShortId(str(r.get("short_id")));
                    if (sid.isEmpty()) r.remove("short_id");
                    else r.put("short_id", sid);
                    // Reality over TCP: h3 ALPN is meaningless and
                    // some Xray servers fall back on it; drop it.
                    if (tls.get("alpn") instanceof List) {
                        List<Object> alpn = new ArrayList<>();
                        for (Object a : (List<Object>) tls.get("alpn")) {
                            if (!str(a).equalsIgnoreCase("h3")) alpn.add(a);
                        }
                        if (alpn.isEmpty()) tls.remove("alpn");
                        else tls.put("alpn", alpn);
                    }
                }
                if (tls.get("utls") instanceof Map) {
                    Map<String, Object> utls =
                            (Map<String, Object>) tls.get("utls");
                    String fp = normalizeFingerprint(
                            str(utls.get("fingerprint")), reality);
                    if (fp.isEmpty()) tls.remove("utls");
                    else utls.put("fingerprint", fp);
                } else if (reality) {
                    Map<String, Object> utls = new LinkedHashMap<>();
                    utls.put("enabled", Boolean.TRUE);
                    utls.put("fingerprint", "chrome");
                    tls.put("utls", utls);
                }
                // v1.14: Vision default REVERTED. On device v1.13
                // (flow=xtls-rprx-vision added by us) also closed
                // with download 0, same as no-flow v1.12, while
                // the same config works in PattNG (Xray core).
                // Flow is now exactly what the link/config says.
            }
        }
    }

    /** No transport block, or an explicit tcp/raw transport. */
    private static boolean isTcpTransport(Map<String, Object> o) {
        if (!(o.get("transport") instanceof Map)) return true;
        String t = str(((Map<?, ?>) o.get("transport")).get("type"))
                .toLowerCase(Locale.ROOT);
        return t.isEmpty() || t.equals("tcp") || t.equals("raw");
    }

    /**
     * v1.18: stored form is just the outbound list (internal
     * representation converted to Xray JSON by XrayConfig).
     * Old stored configs (with sing-box dns/route/inbounds) still
     * parse: only outbounds are read. No sing-box config is
     * generated any more.
     */
    private static Map<String, Object> baseConfig() {
        return new LinkedHashMap<>();
    }

    /** Repair stored outbound defaults before Xray conversion. */
    static Map<String, Object> firstOutbound(String fullJson)
            throws ConfigException {
        Map<String, Object> root = parseJsonObject(fullJson);
        repairOutbounds(root);
        Map<String, Object> o = firstProxyOutbound(root);
        if (o == null) throw new ConfigException("outbound پیدا نشد");
        return o;
    }

    private static Map<String, Object> directOutbound() {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("type", "direct");
        d.put("tag", "direct");
        return d;
    }

    // ------------------------------------------------------------ links

    private static final class LinkParts {
        String userinfo = "";
        String host = "";
        int port = 0;
        String name = "";
        final Map<String, String> query = new LinkedHashMap<>();
        int spxLen = -1;
        String spiderX = "";
    }

    private static LinkParts parseLink(String link) throws ConfigException {
        try {
            String s = link.trim();
            int schemeEnd = s.indexOf("://");
            String rest = s.substring(schemeEnd + 3);
            LinkParts lp = new LinkParts();
            int hash = rest.indexOf('#');
            if (hash >= 0) {
                lp.name = urlDecode(rest.substring(hash + 1));
                rest = rest.substring(0, hash);
            }
            int q = rest.indexOf('?');
            if (q >= 0) {
                for (String pair : rest.substring(q + 1).split("&")) {
                    int eq = pair.indexOf('=');
                    if (eq > 0) {
                        lp.query.put(urlDecode(pair.substring(0, eq)).toLowerCase(Locale.ROOT),
                                urlDecode(pair.substring(eq + 1)));
                    }
                }
                rest = rest.substring(0, q);
            }
            int slash = rest.indexOf('/');
            if (slash >= 0) rest = rest.substring(0, slash);
            int at = rest.lastIndexOf('@');
            if (at < 0) throw new ConfigException("لینک معتبر نیست (کاربر/کلید نداره)");
            lp.userinfo = urlDecode(rest.substring(0, at));
            String hostPort = rest.substring(at + 1);
            parseHostPort(lp, hostPort);
            return lp;
        } catch (ConfigException e) {
            throw e;
        } catch (Exception e) {
            throw new ConfigException("لینک خونده نشد؛ کامل و درست بودنش رو چک کن");
        }
    }

    private static void parseHostPort(LinkParts lp, String hostPort)
            throws ConfigException {
        String hp = hostPort.trim();
        if (hp.startsWith("[")) {
            int close = hp.indexOf(']');
            if (close < 0) throw new ConfigException("آدرس سرور توی لینک معتبر نیست");
            lp.host = hp.substring(1, close);
            String tail = hp.substring(close + 1);
            if (!tail.startsWith(":")) throw new ConfigException("پورت سرور توی لینک نیست");
            lp.port = parsePort(tail.substring(1));
        } else {
            int colon = hp.lastIndexOf(':');
            if (colon <= 0) throw new ConfigException("پورت سرور توی لینک نیست");
            lp.host = urlDecode(hp.substring(0, colon));
            lp.port = parsePort(hp.substring(colon + 1));
        }
        if (lp.host.isEmpty()) throw new ConfigException("آدرس سرور توی لینک خالیه");
    }

    private static int parsePort(String s) throws ConfigException {
        try {
            int p = Integer.parseInt(s.trim());
            if (p < 1 || p > 65535) throw new NumberFormatException();
            return p;
        } catch (NumberFormatException e) {
            throw new ConfigException("پورت سرور توی لینک معتبر نیست");
        }
    }

    private static Map<String, Object> serverBase(String type, LinkParts lp) {
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("type", type);
        o.put("tag", "proxy");
        o.put("server", lp.host);
        o.put("server_port", lp.port);
        return o;
    }

    private static Map<String, Object> tlsBlock(LinkParts lp, boolean reality)
            throws ConfigException {
        Map<String, Object> tls = new LinkedHashMap<>();
        tls.put("enabled", Boolean.TRUE);
        // v1.14: for Reality the SNI must be the camouflage name
        // from sni/peer only. The host parameter is a transport
        // host (ws/http) in Xray links and using it as Reality
        // SNI makes the server fall back to the dest site and
        // close. Plain TLS keeps the host fallback.
        String sni = reality
                ? firstNonEmpty(lp.query.get("sni"), lp.query.get("peer"))
                : firstNonEmpty(lp.query.get("sni"), lp.query.get("peer"),
                        lp.query.get("host"));
        if (sni.isEmpty() && isHostname(lp.host)) sni = lp.host;
        sni = sni.trim().toLowerCase(Locale.ROOT);
        while (sni.endsWith(".")) sni = sni.substring(0, sni.length() - 1);
        if (!sni.isEmpty()) tls.put("server_name", sni);
        if ("1".equals(lp.query.get("insecure"))
                || "true".equalsIgnoreCase(lp.query.getOrDefault("allowinsecure", ""))
                || "1".equals(lp.query.get("allowinsecure"))
                || "true".equalsIgnoreCase(lp.query.getOrDefault("allow_insecure", ""))
                || "true".equalsIgnoreCase(lp.query.getOrDefault("skip-cert-verify", ""))) {
            tls.put("insecure", Boolean.TRUE);
        }
        String alpn = lp.query.getOrDefault("alpn", "");
        if (!alpn.isEmpty()) {
            List<Object> list = new ArrayList<>();
            for (String a : alpn.split(",")) {
                String v = a.trim();
                if (v.isEmpty()) continue;
                if (reality && v.equalsIgnoreCase("h3")) continue;
                list.add(v);
            }
            if (!list.isEmpty()) tls.put("alpn", list);
        }
        String fp = normalizeFingerprint(lp.query.getOrDefault("fp", ""), reality);
        if (!fp.isEmpty()) {
            Map<String, Object> utls = new LinkedHashMap<>();
            utls.put("enabled", Boolean.TRUE);
            utls.put("fingerprint", fp);
            tls.put("utls", utls);
        }
        if (reality) {
            String pbkRaw = lp.query.getOrDefault("pbk", "");
            if (!isValidPublicKey(pbkRaw)) {
                throw new ConfigException(
                        "کلید عمومی Reality (pbk) معتبر نیست؛ لینک کامل را بچسبان");
            }
            String sidRaw = lp.query.getOrDefault("sid", "");
            if (!sidRaw.trim().isEmpty() && !isValidShortId(sidRaw)) {
                throw new ConfigException(
                        "shortId ‏(sid) کانفیگ Reality معتبر نیست؛ لینک کامل را بچسبان");
            }
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("enabled", Boolean.TRUE);
            r.put("public_key", normalizePublicKey(pbkRaw));
            String sid = normalizeShortId(sidRaw);
            if (!sid.isEmpty()) r.put("short_id", sid);
            tls.put("reality", r);
            // spx (spiderX): v1.18 Xray only, keep the real value
            // for XrayConfig (length only in the report shape).
            String spx = firstNonEmpty(lp.query.get("spx"),
                    lp.query.get("spiderx"));
            lp.spxLen = spx.length();
            lp.spiderX = spx;
        }
        return tls;
    }

    private static void addTransport(Map<String, Object> o, LinkParts lp)
            throws ConfigException {
        String type = lp.query.getOrDefault("type",
                lp.query.getOrDefault("net", "tcp")).toLowerCase(Locale.ROOT);
        if (type.equals("tcp") || type.equals("raw") || type.isEmpty()) {
            String header = lp.query.getOrDefault("headertype", "");
            if (!header.isEmpty() && !header.equalsIgnoreCase("none")) {
                throw new ConfigException("این کانفیگ headerType=" + header
                        + " دارد که هسته پشتیبانی نمی‌کند؛ کانفیگ tcp/ws/grpc بده");
            }
            return;
        }
        Map<String, Object> tr = new LinkedHashMap<>();
        switch (type) {
            case "ws": {
                tr.put("type", "ws");
                String path = lp.query.getOrDefault("path", "/");
                if (path.isEmpty()) path = "/";
                // v1.12: ws early data is encoded as path?ed=2048
                int edAt = path.indexOf("?ed=");
                if (edAt >= 0) {
                    String ed = path.substring(edAt + 4);
                    int amp = ed.indexOf('&');
                    if (amp >= 0) ed = ed.substring(0, amp);
                    try {
                        int maxEd = Integer.parseInt(ed.trim());
                        if (maxEd > 0) {
                            tr.put("max_early_data", maxEd);
                            tr.put("early_data_header_name",
                                    "Sec-WebSocket-Protocol");
                        }
                    } catch (NumberFormatException ignored) { }
                    path = path.substring(0, edAt);
                    if (path.isEmpty()) path = "/";
                }
                tr.put("path", path);
                String host = lp.query.getOrDefault("host", "");
                if (!host.isEmpty()) {
                    Map<String, Object> headers = new LinkedHashMap<>();
                    headers.put("Host", host);
                    tr.put("headers", headers);
                }
                break;
            }
            case "grpc": {
                tr.put("type", "grpc");
                String svc = firstNonEmpty(lp.query.get("servicename"),
                        lp.query.get("service_name"), lp.query.get("path"));
                if (!svc.isEmpty()) tr.put("service_name", svc);
                break;
            }
            case "http":
            case "h2": {
                tr.put("type", "http");
                String host = lp.query.getOrDefault("host", "");
                if (!host.isEmpty()) {
                    List<Object> hosts = new ArrayList<>();
                    for (String h : host.split(",")) {
                        if (!h.trim().isEmpty()) hosts.add(h.trim());
                    }
                    if (!hosts.isEmpty()) tr.put("host", hosts);
                }
                String path = lp.query.getOrDefault("path", "/");
                tr.put("path", path.isEmpty() ? "/" : path);
                break;
            }
            case "xhttp":
            case "splithttp": {
                // v1.18: Xray supports xhttp (sing-box did not).
                tr.put("type", "xhttp");
                String host = lp.query.getOrDefault("host", "");
                if (!host.isEmpty()) tr.put("host", host);
                String path = lp.query.getOrDefault("path", "/");
                tr.put("path", path.isEmpty() ? "/" : path);
                String mode = lp.query.getOrDefault("mode", "");
                if (!mode.isEmpty()) tr.put("mode", mode);
                break;
            }
            case "httpupgrade": {
                tr.put("type", "httpupgrade");
                String host = lp.query.getOrDefault("host", "");
                if (!host.isEmpty()) tr.put("host", host);
                String path = lp.query.getOrDefault("path", "/");
                tr.put("path", path.isEmpty() ? "/" : path);
                break;
            }
            default:
                // NEVER silently drop an unknown transport: the
                // core would dial plain TCP, the server closes
                // after connecting and download stays 0 with no
                // readable reason.
                throw new ConfigException("ترنسپورت «" + type
                        + "» را هسته Xray پشتیبانی نمی‌کند؛ "
                        + "کانفیگ tcp/ws/grpc/xhttp/httpupgrade بده");
        }
        o.put("transport", tr);
    }

    private static Map<String, Object> vlessOutbound(LinkParts lp)
            throws ConfigException {
        if (lp.userinfo.isEmpty()) throw new ConfigException("لینک VLESS کلید (UUID) نداره");
        // v1.16: VLESS encryption (mlkem768x25519plus...) is an
        // VLESS encryption is an Xray feature (PattNG configs
        // carry it). Keep it as a marker for XrayConfig, which
        // passes it verbatim to the Xray core.
        String encryption = lp.query.getOrDefault("encryption", "").trim();
        if (!encryption.isEmpty() && !encryption.equalsIgnoreCase("none")
                && !encryption.matches(
                        "mlkem768x25519plus\\.[A-Za-z0-9._-]+")) {
            throw new ConfigException(
                    "encryption این کانفیگ VLESS شناخته نشد؛ "
                    + "فقط encryption خود Xray (mlkem768x25519plus) قبول است");
        }
        Map<String, Object> o = serverBase("vless", lp);
        if (!encryption.isEmpty() && !encryption.equalsIgnoreCase("none")) {
            o.put("_xray_encryption", encryption);
        }
        o.put("uuid", lp.userinfo);
        String flow = lp.query.getOrDefault("flow", "").trim();
        // v1.14: no Vision default (reverted, see repairOutbounds).
        // flow is exactly what the link says; flow=none = no flow.
        if (!flow.isEmpty() && !flow.equalsIgnoreCase("none")) {
            o.put("flow", flow);
        }
        String pe = firstNonEmpty(lp.query.get("packetencoding"),
                lp.query.get("packet-encoding"));
        if (!pe.isEmpty()) o.put("packet_encoding", pe.toLowerCase(Locale.ROOT));
        String security = lp.query.getOrDefault("security", "").toLowerCase(Locale.ROOT);
        if (security.equals("reality")
                && lp.query.getOrDefault("pbk", "").isEmpty()) {
            throw new ConfigException(
                    "کانفیگ Reality کلید عمومی (pbk) ندارد؛ لینک کامل را بچسبان");
        }
        if (security.equals("tls") || security.equals("reality")) {
            o.put("tls", tlsBlock(lp, security.equals("reality")));
            if (lp.spxLen >= 0) o.put("_spx_len", lp.spxLen);
            if (!lp.spiderX.isEmpty()) o.put("_spider_x", lp.spiderX);
        }
        addTransport(o, lp);
        return o;
    }

    private static Map<String, Object> trojanOutbound(LinkParts lp)
            throws ConfigException {
        if (lp.userinfo.isEmpty()) throw new ConfigException("لینک Trojan رمز نداره");
        Map<String, Object> o = serverBase("trojan", lp);
        o.put("password", lp.userinfo);
        o.put("tls", tlsBlock(lp, false));
        addTransport(o, lp);
        return o;
    }

    private static Map<String, Object> hysteria2Outbound(LinkParts lp)
            throws ConfigException {
        if (lp.userinfo.isEmpty()) throw new ConfigException("لینک Hysteria2 رمز نداره");
        Map<String, Object> o = serverBase("hysteria2", lp);
        o.put("password", lp.userinfo);
        String obfs = lp.query.getOrDefault("obfs", "");
        if (!obfs.isEmpty()) {
            Map<String, Object> ob = new LinkedHashMap<>();
            ob.put("type", obfs);
            ob.put("password", lp.query.getOrDefault("obfs-password", ""));
            o.put("obfs", ob);
        }
        o.put("tls", tlsBlock(lp, false));
        return o;
    }

    private static Map<String, Object> tuicOutbound(LinkParts lp)
            throws ConfigException {
        int colon = lp.userinfo.indexOf(':');
        if (colon <= 0) throw new ConfigException("لینک TUIC باید UUID و رمز داشته باشه");
        Map<String, Object> o = serverBase("tuic", lp);
        o.put("uuid", lp.userinfo.substring(0, colon));
        o.put("password", lp.userinfo.substring(colon + 1));
        String cc = lp.query.getOrDefault("congestion_control", "");
        if (!cc.isEmpty()) o.put("congestion_control", cc);
        String relay = lp.query.getOrDefault("udp_relay_mode", "");
        if (!relay.isEmpty()) o.put("udp_relay_mode", relay);
        o.put("tls", tlsBlock(lp, false));
        return o;
    }

    private static LinkParts parseSsLink(String link) throws ConfigException {
        String s = link.trim();
        String rest = s.substring(s.indexOf("://") + 3);
        LinkParts lp = new LinkParts();
        int hash = rest.indexOf('#');
        if (hash >= 0) {
            lp.name = urlDecode(rest.substring(hash + 1));
            rest = rest.substring(0, hash);
        }
        int q = rest.indexOf('?');
        if (q >= 0) rest = rest.substring(0, q); // plugin params unsupported
        int at = rest.lastIndexOf('@');
        if (at >= 0) {
            String userinfo = rest.substring(0, at);
            String decoded = tryBase64(userinfo);
            lp.userinfo = decoded != null && decoded.contains(":")
                    ? decoded : urlDecode(userinfo);
            parseHostPort(lp, rest.substring(at + 1));
        } else {
            String decoded = tryBase64(rest);
            if (decoded == null) throw new ConfigException("لینک Shadowsocks خونده نشد");
            int dat = decoded.lastIndexOf('@');
            if (dat < 0) throw new ConfigException("لینک Shadowsocks معتبر نیست");
            lp.userinfo = decoded.substring(0, dat);
            parseHostPort(lp, decoded.substring(dat + 1));
        }
        return lp;
    }

    private static Map<String, Object> ssOutbound(LinkParts lp)
            throws ConfigException {
        int colon = lp.userinfo.indexOf(':');
        if (colon <= 0) throw new ConfigException("لینک Shadowsocks روش و رمز نداره");
        Map<String, Object> o = serverBase("shadowsocks", lp);
        o.put("method", lp.userinfo.substring(0, colon));
        o.put("password", lp.userinfo.substring(colon + 1));
        return o;
    }

    private static Map<String, Object> vmessOutbound(String link)
            throws ConfigException {
        String body = link.trim().substring(link.indexOf("://") + 3);
        int hash = body.indexOf('#');
        if (hash >= 0) body = body.substring(0, hash);
        String json = tryBase64(body);
        if (json == null) throw new ConfigException("لینک VMess خونده نشد");
        Map<String, Object> v = parseJsonObject(json);
        String add = str(v.get("add"));
        String id = str(v.get("id"));
        if (add.isEmpty() || id.isEmpty()) {
            throw new ConfigException("لینک VMess آدرس یا UUID نداره");
        }
        LinkParts lp = new LinkParts();
        lp.host = add;
        lp.port = parsePort(numToString(v.get("port")));
        lp.name = str(v.get("ps"));
        String net = str(v.get("net")).toLowerCase(Locale.ROOT);
        if (!net.isEmpty()) lp.query.put("type", net);
        if (!str(v.get("host")).isEmpty()) lp.query.put("host", str(v.get("host")));
        if (!str(v.get("path")).isEmpty()) lp.query.put("path", str(v.get("path")));
        if (!str(v.get("sni")).isEmpty()) lp.query.put("sni", str(v.get("sni")));
        if (!str(v.get("alpn")).isEmpty()) lp.query.put("alpn", str(v.get("alpn")));
        if (!str(v.get("fp")).isEmpty()) lp.query.put("fp", str(v.get("fp")));
        if (!str(v.get("type")).isEmpty()
                && !str(v.get("type")).equalsIgnoreCase("none")) {
            lp.query.put("headertype", str(v.get("type")));
        }
        if ("true".equalsIgnoreCase(str(v.get("allowInsecure")))
                || "1".equals(str(v.get("allowInsecure")))
                || "true".equalsIgnoreCase(str(v.get("insecure")))) {
            lp.query.put("allowinsecure", "true");
        }
        Map<String, Object> o = serverBase("vmess", lp);
        o.put("uuid", id);
        String scy = str(v.get("scy"));
        o.put("security", scy.isEmpty() ? "auto" : scy);
        Object aid = v.get("aid");
        if (aid != null && !"0".equals(numToString(aid))) {
            try { o.put("alter_id", Integer.parseInt(numToString(aid))); }
            catch (NumberFormatException ignored) { }
        }
        String vpe = firstNonEmpty(str(v.get("packetEncoding")),
                str(v.get("packet-encoding")));
        if (vpe.equalsIgnoreCase("xudp") || vpe.equalsIgnoreCase("packetaddr")) {
            o.put("packet_encoding", vpe.toLowerCase(Locale.ROOT));
        }
        if ("tls".equalsIgnoreCase(str(v.get("tls")))
                || "true".equalsIgnoreCase(str(v.get("tls")))) {
            o.put("tls", tlsBlock(lp, false));
        }
        addTransport(o, lp);
        o.put("_name", lp.name);
        return o;
    }

    // ------------------------------------------------------------ helpers

    private static Map<String, Object> parseJsonObject(String json)
            throws ConfigException {
        try {
            Object v = MiniJson.parse(json);
            if (v instanceof Map) {
                @SuppressWarnings("unchecked")
                Map<String, Object> m = (Map<String, Object>) v;
                return m;
            }
        } catch (MiniJson.JsonException ignored) {
        }
        throw new ConfigException("JSON معتبر نیست؛ کامل بودنش رو چک کن");
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> mapList(Object v) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (v instanceof List) {
            for (Object item : (List<Object>) v) {
                if (item instanceof Map) out.add((Map<String, Object>) item);
            }
        }
        return out;
    }

    private static boolean isProxyType(String type) {
        return !(type.equals("direct") || type.equals("block")
                || type.equals("dns") || type.isEmpty());
    }

    private static Map<String, Object> firstProxyOutbound(Map<String, Object> root) {
        for (Map<String, Object> o : mapList(root.get("outbounds"))) {
            if (isProxyType(str(o.get("type")))) return o;
        }
        return null;
    }

    private static Map<String, Object> firstEndpoint(Map<String, Object> root) {
        List<Map<String, Object>> eps = mapList(root.get("endpoints"));
        return eps.isEmpty() ? null : eps.get(0);
    }

    private static String firstProxyTag(Map<String, Object> root) {
        Map<String, Object> o = firstProxyOutbound(root);
        if (o != null && !str(o.get("tag")).isEmpty()) return str(o.get("tag"));
        Map<String, Object> ep = firstEndpoint(root);
        if (ep != null) return str(ep.get("tag"));
        return o == null ? "" : "proxy";
    }

    static String str(Object v) {
        return v == null ? "" : String.valueOf(v).trim();
    }

    private static String numToString(Object v) {
        if (v == null) return "";
        if (v instanceof Double) {
            double d = (Double) v;
            if (d == Math.rint(d)) return String.valueOf((long) d);
        }
        return String.valueOf(v).trim();
    }

    private static String firstNonEmpty(String... values) {
        for (String v : values) if (v != null && !v.trim().isEmpty()) return v.trim();
        return "";
    }

    private static String tryBase64(String s) {
        try {
            String t = s.trim().replace('-', '+').replace('_', '/');
            while (t.length() % 4 != 0) t += "=";
            byte[] bytes = Base64.getDecoder().decode(t);
            return new String(bytes, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    private static String urlDecode(String s) {
        if (s == null) return "";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%' && i + 2 < s.length()) {
                try {
                    out.write(Integer.parseInt(s.substring(i + 1, i + 3), 16));
                    i += 2;
                    continue;
                } catch (NumberFormatException ignored) {
                }
            }
            byte[] b = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
            out.write(b, 0, b.length);
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------ JSON out

    static String writeJson(Object value) {
        StringBuilder sb = new StringBuilder();
        writeValue(sb, value);
        return sb.toString();
    }

    private static void writeValue(StringBuilder sb, Object v) {
        if (v == null) {
            sb.append("null");
        } else if (v instanceof String) {
            writeString(sb, (String) v);
        } else if (v instanceof Boolean || v instanceof Integer
                || v instanceof Long) {
            sb.append(v);
        } else if (v instanceof Double) {
            sb.append(numToString(v));
        } else if (v instanceof Map) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                if (!first) sb.append(',');
                first = false;
                writeString(sb, String.valueOf(e.getKey()));
                sb.append(':');
                writeValue(sb, e.getValue());
            }
            sb.append('}');
        } else if (v instanceof List) {
            sb.append('[');
            boolean first = true;
            for (Object item : (List<?>) v) {
                if (!first) sb.append(',');
                first = false;
                writeValue(sb, item);
            }
            sb.append(']');
        } else {
            writeString(sb, String.valueOf(v));
        }
    }

    private static void writeString(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        sb.append('"');
    }
}
