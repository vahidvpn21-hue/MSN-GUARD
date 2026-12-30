package com.vahid.proxyapp;

import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Proxy model + parsers (pure Java, unit-tested on desktop).
 * Types: http, https, socks5, wireguard, and Xray types
 * vless/vmess/trojan/shadowsocks (raw share link kept in {@code raw}).
 * Sources: pasted list, subscription body (plain lines or whole-body
 * Base64), JSON array, basic Clash YAML, WireGuard .conf text.
 * Secrets (passwords, WG private keys) live only in app-private
 * storage; never in reports/logs/source.
 */
public final class ProxyItem {
    public String type = "http";      // http | https | socks5 | wireguard
    public String name = "";
    public String host = "";
    public int port = 0;
    public String username = "";
    public String password = "";
    public String wgConf = "";        // wireguard only: full .conf text
    public String raw = "";           // xray types: original share link
    public String security = "";      // xray types: reality | tls | none
    public boolean favorite = false;
    public transient long pingMs = -1;      // -1 unknown, -2 failed
    public transient double speedMbps = -1; // -1 unknown
    public transient boolean testing = false;

    public String key() {
        return type + "|" + host.toLowerCase(Locale.ROOT) + "|" + port
                + "|" + username + "|" + (type.equals("wireguard")
                ? Integer.toHexString(wgConf.hashCode())
                : isXrayType() ? Integer.toHexString(
                        raw.split("#", 2)[0].hashCode()) : "");
    }

    public String displayName() {
        if (name != null && !name.trim().isEmpty()) return name.trim();
        return host + ":" + port;
    }

    public String typeLabel() {
        switch (type) {
            case "https": return "HTTPS";
            case "socks5": return "SOCKS5";
            case "wireguard": return "WireGuard";
            case "vless": return "VLESS";
            case "vmess": return "VMess";
            case "trojan": return "Trojan";
            case "shadowsocks": return "Shadowsocks";
            default: return "HTTP";
        }
    }

    public boolean isXrayType() {
        return type.equals("vless") || type.equals("vmess")
                || type.equals("trojan") || type.equals("shadowsocks");
    }

    /** Types this build can run; anything else in old storage is dropped. */
    public static boolean isSupportedType(String t) {
        if (t == null) return false;
        switch (t) {
            case "http": case "https": case "socks5": case "wireguard":
            case "vless": case "vmess": case "trojan":
            case "shadowsocks":
                return true;
            default:
                return false;
        }
    }

    /**
     * Selection after dropping unsupported stored items (v1.22):
     * keep the same item if it survived, else the first remaining,
     * else -1. kept[i] says whether stored item i survived.
     */
    public static int migratedSelection(boolean[] kept, int oldSelected) {
        int remaining = 0, mapped = -1;
        for (int i = 0; i < kept.length; i++) {
            if (!kept[i]) continue;
            if (i == oldSelected) mapped = remaining;
            remaining++;
        }
        if (remaining == 0) return -1;
        return mapped >= 0 ? mapped : 0;
    }

    /** "VLESS / reality" style label for the tidy list rows. */
    public String typeSecurityLabel() {
        if (isXrayType() && security != null && !security.isEmpty()
                && !security.equals("none")) {
            return typeLabel() + " / " + security;
        }
        return typeLabel();
    }

    /** Share/export link for clipboard export (user's own config). */
    public String exportLink() {
        if (isXrayType() && raw != null && !raw.isEmpty()) return raw;
        if (type.equals("wireguard")) return wgConf;
        StringBuilder sb = new StringBuilder();
        sb.append(type).append("://");
        if (username != null && !username.isEmpty()) {
            sb.append(username);
            if (password != null && !password.isEmpty()) {
                sb.append(':').append(password);
            }
            sb.append('@');
        }
        sb.append(host).append(':').append(port);
        if (name != null && !name.isEmpty()) sb.append('#').append(name);
        return sb.toString();
    }

    // ------------------------------------------------------------ parsing

    public static final class ParseResult {
        public final List<ProxyItem> items = new ArrayList<>();
        public int skipped = 0;
    }

    /** Parse any pasted/fetched text: WG conf, list, Base64, JSON, Clash YAML. */
    public static ParseResult parseAny(String text) {
        ParseResult r = new ParseResult();
        if (text == null) return r;
        String t = text.trim().replace("&amp;", "&");
        if (t.isEmpty()) return r;
        if (looksLikeWgConf(t)) {
            ProxyItem wg = parseWgConf(t);
            if (wg != null) r.items.add(wg); else r.skipped++;
            return r;
        }
        // Whole-body Base64 subscription (common format).
        String decoded = tryBase64Decode(t);
        if (decoded != null && (decoded.contains("://")
                || decoded.contains("[Interface]"))) {
            return parseAny(decoded);
        }
        if (t.startsWith("[") && t.contains("{")) {
            parseJsonArray(t, r);
            if (!r.items.isEmpty()) return r;
        }
        if (t.contains("proxies:") || t.contains("- name:")) {
            parseClashYaml(t, r);
            if (!r.items.isEmpty()) return r;
        }
        for (String raw : t.split("\\r?\\n")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            ProxyItem it = parseLine(line);
            if (it != null) r.items.add(it); else r.skipped++;
        }
        dedupe(r);
        return r;
    }

    private static void dedupe(ParseResult r) {
        Map<String, ProxyItem> seen = new LinkedHashMap<>();
        for (ProxyItem it : r.items) seen.putIfAbsent(it.key(), it);
        r.items.clear();
        r.items.addAll(seen.values());
    }

    static String tryBase64Decode(String t) {
        String compact = t.replaceAll("\\s+", "");
        if (compact.length() < 24) return null;
        if (!compact.matches("[A-Za-z0-9+/=_-]+")) return null;
        try {
            String s = compact.replace('-', '+').replace('_', '/');
            while (s.length() % 4 != 0) s += "=";
            byte[] b = Base64.getDecoder().decode(s);
            String out = new String(b, StandardCharsets.UTF_8);
            // Must look like text lines, not binary garbage.
            int printable = 0;
            for (int i = 0; i < out.length(); i++) {
                char c = out.charAt(i);
                if (c == '\n' || c == '\r' || c == '\t' || (c >= 32 && c < 0xFFFD)) printable++;
            }
            if (out.length() == 0 || printable < out.length() * 0.95) return null;
            return out;
        } catch (Throwable e) {
            return null;
        }
    }

    /** One line: scheme://[user:pass@]host:port[#name] | host:port | host:port:user:pass */
    public static ProxyItem parseLine(String line) {
        try {
            String s = line.trim();
            ProxyItem xr = parseXrayLink(s);
            if (xr != null) return xr;
            String name = "";
            int hash = s.indexOf('#');
            if (hash >= 0) {
                name = urlDecode(s.substring(hash + 1));
                s = s.substring(0, hash);
            }
            String type = "http";
            int scheme = s.indexOf("://");
            if (scheme > 0) {
                String sch = s.substring(0, scheme).toLowerCase(Locale.ROOT);
                s = s.substring(scheme + 3);
                switch (sch) {
                    case "http": type = "http"; break;
                    case "https": type = "https"; break;
                    case "socks": case "socks5": case "socks5h": type = "socks5"; break;
                    default: return null; // unsupported scheme
                }
            }
            // strip any path/query
            int slash = s.indexOf('/');
            if (slash >= 0) s = s.substring(0, slash);
            int q = s.indexOf('?');
            if (q >= 0) s = s.substring(0, q);
            String user = "", pass = "";
            int at = s.lastIndexOf('@');
            if (at >= 0) {
                String auth = s.substring(0, at);
                s = s.substring(at + 1);
                int colon = auth.indexOf(':');
                if (colon >= 0) {
                    user = urlDecode(auth.substring(0, colon));
                    pass = urlDecode(auth.substring(colon + 1));
                } else user = urlDecode(auth);
            }
            String host;
            int port;
            if (s.startsWith("[")) { // IPv6 literal
                int close = s.indexOf(']');
                if (close < 0) return null;
                host = s.substring(1, close);
                String rest = s.substring(close + 1);
                if (!rest.startsWith(":")) return null;
                port = Integer.parseInt(rest.substring(1));
            } else {
                String[] parts = s.split(":");
                if (parts.length == 2) {
                    host = parts[0]; port = Integer.parseInt(parts[1]);
                } else if (parts.length == 4 && user.isEmpty()) {
                    // host:port:user:pass (common sold-proxy format)
                    host = parts[0]; port = Integer.parseInt(parts[1]);
                    user = parts[2]; pass = parts[3];
                } else return null;
            }
            host = host.trim();
            if (host.isEmpty() || port <= 0 || port > 65535) return null;
            if (!host.matches("[A-Za-z0-9._\\-:]+")) return null;
            ProxyItem it = new ProxyItem();
            it.type = type; it.host = host; it.port = port;
            it.username = user; it.password = pass; it.name = name;
            return it;
        } catch (Throwable e) {
            return null;
        }
    }

    /** vless/vmess/trojan/ss share link via XrayLink parser. */
    public static ProxyItem parseXrayLink(String line) {
        String low = line.trim().toLowerCase(Locale.ROOT);
        if (!low.startsWith("vless://") && !low.startsWith("vmess://")
                && !low.startsWith("trojan://") && !low.startsWith("ss://")) {
            return null;
        }
        try {
            XrayLink.Parsed parsed = XrayLink.importInput(line.trim());
            Map<String, Object> o = XrayLink.firstOutbound(parsed.fullJson);
            ProxyItem it = new ProxyItem();
            it.type = parsed.protocol;
            it.raw = line.trim();
            it.name = parsed.name;
            String ep = parsed.endpoint;
            int colon = ep.lastIndexOf(':');
            if (colon > 0) {
                it.host = ep.substring(0, colon);
                it.port = Integer.parseInt(ep.substring(colon + 1));
            } else {
                it.host = ep;
            }
            if (it.host.isEmpty() || it.port <= 0) return null;
            it.security = "none";
            if (o.get("tls") instanceof Map) {
                Map<?, ?> tls = (Map<?, ?>) o.get("tls");
                it.security = tls.containsKey("reality") ? "reality" : "tls";
            }
            return it;
        } catch (Throwable e) {
            return null;
        }
    }

    private static String urlDecode(String s) {
        try {
            return URLDecoder.decode(s, "UTF-8");
        } catch (UnsupportedEncodingException | IllegalArgumentException e) {
            return s;
        }
    }

    // ------------------------------------------------------------ WireGuard

    public static boolean looksLikeWgConf(String t) {
        String low = t.toLowerCase(Locale.ROOT);
        return low.contains("[interface]") && low.contains("privatekey");
    }

    /** Minimal .conf reader: endpoint host:port for display; full text kept. */
    public static ProxyItem parseWgConf(String text) {
        Map<String, String> iface = new LinkedHashMap<>();
        Map<String, String> peer = new LinkedHashMap<>();
        Map<String, String> cur = null;
        for (String raw : text.split("\\r?\\n")) {
            String line = raw.trim();
            if (line.startsWith("#") || line.startsWith(";")) continue;
            if (line.equalsIgnoreCase("[Interface]")) { cur = iface; continue; }
            if (line.equalsIgnoreCase("[Peer]")) { cur = peer; continue; }
            int eq = line.indexOf('=');
            if (cur != null && eq > 0) {
                cur.put(line.substring(0, eq).trim().toLowerCase(Locale.ROOT),
                        line.substring(eq + 1).trim());
            }
        }
        if (!iface.containsKey("privatekey") || !peer.containsKey("publickey")
                || !peer.containsKey("endpoint")) return null;
        String ep = peer.get("endpoint");
        ProxyItem it = new ProxyItem();
        it.type = "wireguard";
        it.wgConf = text.trim();
        int colon = ep.lastIndexOf(':');
        if (colon > 0) {
            it.host = ep.substring(0, colon).replace("[", "").replace("]", "");
            try { it.port = Integer.parseInt(ep.substring(colon + 1)); }
            catch (NumberFormatException ignored) { }
        } else it.host = ep;
        it.name = "WireGuard " + it.host;
        return it;
    }

    /** Xray wireguard outbound settings map, or null if conf incomplete. */
    Map<String, Object> wgXraySettings(String serverAddress)
            throws XrayLink.ConfigException {
        Map<String, String> iface = new LinkedHashMap<>();
        List<Map<String, String>> peers = new ArrayList<>();
        Map<String, String> cur = null;
        for (String rawLine : wgConf.split("\\r?\\n")) {
            String line = rawLine.trim();
            if (line.startsWith("#") || line.startsWith(";")) continue;
            if (line.equalsIgnoreCase("[Interface]")) { cur = iface; continue; }
            if (line.equalsIgnoreCase("[Peer]")) {
                cur = new LinkedHashMap<>(); peers.add(cur); continue;
            }
            int eq = line.indexOf('=');
            if (cur != null && eq > 0) {
                cur.put(line.substring(0, eq).trim().toLowerCase(Locale.ROOT),
                        line.substring(eq + 1).trim());
            }
        }
        if (!iface.containsKey("privatekey") || peers.isEmpty()) {
            throw new XrayLink.ConfigException("کانفیگ WireGuard کامل نیست");
        }
        Map<String, Object> settings = new LinkedHashMap<>();
        settings.put("secretKey", iface.get("privatekey"));
        List<Object> address = new ArrayList<>(splitCsv(iface.get("address")));
        if (address.isEmpty()) address.add("10.0.0.2/32");
        settings.put("address", address);
        String mtu = iface.get("mtu");
        if (mtu != null) {
            try { settings.put("mtu", Integer.parseInt(mtu)); }
            catch (NumberFormatException ignored) { }
        }
        List<Object> peerList = new ArrayList<>();
        for (Map<String, String> peer : peers) {
            String ep = peer.getOrDefault("endpoint", "");
            int colon = ep.lastIndexOf(':');
            if (colon <= 0) continue;
            int epPort;
            try { epPort = Integer.parseInt(ep.substring(colon + 1)); }
            catch (NumberFormatException e) { continue; }
            Map<String, Object> pm = new LinkedHashMap<>();
            pm.put("publicKey", peer.getOrDefault("publickey", ""));
            pm.put("endpoint", serverAddress + ":" + epPort);
            if (peer.containsKey("presharedkey")) {
                pm.put("preSharedKey", peer.get("presharedkey"));
            }
            String ka = peer.get("persistentkeepalive");
            if (ka != null) {
                try { pm.put("keepAlive", Integer.parseInt(ka)); }
                catch (NumberFormatException ignored) { }
            }
            peerList.add(pm);
        }
        if (peerList.isEmpty()) {
            throw new XrayLink.ConfigException("کانفیگ WireGuard کامل نیست");
        }
        settings.put("peers", peerList);
        return settings;
    }

    private static List<String> splitCsv(String s) {
        List<String> out = new ArrayList<>();
        if (s == null) return out;
        for (String p : s.split(",")) {
            String v = p.trim();
            if (!v.isEmpty()) out.add(v);
        }
        return out;
    }

    // ------------------------------------------------------------ JSON / YAML subs


    /** Build stored Xray outbound (marker JSON) from JSON/YAML fields. */
    private static ProxyItem xrayFromFields(String type, String server,
            int port, String name, String uuid, String password,
            String method, boolean tls, String sni, String network) {
        StringBuilder o = new StringBuilder();
        o.append("{\"type\":").append(jsonStr(type))
                .append(",\"tag\":\"proxy\"")
                .append(",\"server\":").append(jsonStr(server))
                .append(",\"server_port\":").append(port);
        if (!uuid.isEmpty()) o.append(",\"uuid\":").append(jsonStr(uuid));
        if (!password.isEmpty()) {
            o.append(",\"password\":").append(jsonStr(password));
        }
        if (!method.isEmpty()) o.append(",\"method\":").append(jsonStr(method));
        if (tls || type.equals("trojan")) {
            o.append(",\"tls\":{\"enabled\":true");
            if (!sni.isEmpty()) {
                o.append(",\"server_name\":").append(jsonStr(sni));
            }
            o.append('}');
        }
        if (!network.isEmpty() && !network.equals("tcp")) {
            o.append(",\"transport\":{\"type\":")
                    .append(jsonStr(network)).append('}');
        }
        o.append('}');
        ProxyItem it = new ProxyItem();
        it.type = type; it.host = server; it.port = port; it.name = name;
        it.security = (tls || type.equals("trojan")) ? "tls" : "none";
        it.raw = XrayLink.MARKER + "{\"outbounds\":[" + o
                + ",{\"type\":\"direct\",\"tag\":\"direct\"}]}";
        return it;
    }

    private static String mapXrayType(String lt) {
        switch (lt) {
            case "vless": return "vless";
            case "vmess": return "vmess";
            case "trojan": return "trojan";
            case "ss": case "shadowsocks": return "shadowsocks";
            default: return null;
        }
    }

    private static void parseJsonArray(String t, ParseResult r) {
        // Minimal tolerant scan of flat objects (no nested arrays needed).
        int i = 0;
        while (true) {
            int open = t.indexOf('{', i);
            if (open < 0) break;
            int close = t.indexOf('}', open);
            if (close < 0) break;
            String obj = t.substring(open, close + 1);
            i = close + 1;
            String type = jsonField(obj, "type");
            String server = jsonField(obj, "server");
            if (server.isEmpty()) server = jsonField(obj, "host");
            if (server.isEmpty()) server = jsonField(obj, "address");
            String portS = jsonField(obj, "port");
            if (portS.isEmpty()) portS = jsonField(obj, "server_port");
            String lt = type.toLowerCase(Locale.ROOT);
            String mapped = lt.equals("http") ? "http"
                    : lt.equals("https") ? "https"
                    : (lt.equals("socks") || lt.equals("socks5")) ? "socks5"
                    : mapXrayType(lt);
            if (mapped == null || server.isEmpty() || portS.isEmpty()) {
                if (!type.isEmpty()) r.skipped++;
                continue;
            }
            try {
                int port = Integer.parseInt(portS);
                if (port <= 0 || port > 65535) { r.skipped++; continue; }
                String name = jsonField(obj, "name");
                if (name.isEmpty()) name = jsonField(obj, "tag");
                if (mapXrayType(lt) != null) {
                    String method = jsonField(obj, "method");
                    if (method.isEmpty()) method = jsonField(obj, "cipher");
                    String sni = jsonField(obj, "server_name");
                    if (sni.isEmpty()) sni = jsonField(obj, "sni");
                    boolean tls = obj.contains("\"tls\"")
                            && !obj.contains("\"tls\":false")
                            && !obj.contains("\"tls\": false");
                    r.items.add(xrayFromFields(mapped, server, port, name,
                            jsonField(obj, "uuid"),
                            jsonField(obj, "password"), method, tls, sni,
                            jsonField(obj, "network")));
                } else {
                    ProxyItem it = new ProxyItem();
                    it.type = mapped; it.host = server; it.port = port;
                    it.username = jsonField(obj, "username");
                    it.password = jsonField(obj, "password");
                    it.name = name;
                    r.items.add(it);
                }
            } catch (NumberFormatException ignored) { r.skipped++; }
        }
        dedupe(r);
    }

    private static String jsonField(String obj, String field) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile(
                "\"" + field + "\"\\s*:\\s*(?:\"([^\"]*)\"|(\\d+))").matcher(obj);
        if (!m.find()) return "";
        return m.group(1) != null ? m.group(1) : m.group(2);
    }

    private static void parseClashYaml(String t, ParseResult r) {
        Map<String, String> cur = null;
        List<Map<String, String>> all = new ArrayList<>();
        for (String raw : t.split("\\r?\\n")) {
            String line = raw.trim();
            if (line.startsWith("- ")) {
                cur = new LinkedHashMap<>(); all.add(cur);
                line = line.substring(2).trim();
                if (line.isEmpty()) continue;
            }
            if (cur == null) continue;
            int colon = line.indexOf(':');
            if (colon <= 0) continue;
            String k = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String v = line.substring(colon + 1).trim()
                    .replaceAll("^['\"]|['\"]$", "");
            cur.put(k, v);
        }
        for (Map<String, String> m : all) {
            String lt = m.getOrDefault("type", "").toLowerCase(Locale.ROOT);
            String mapped = lt.equals("http") ? "http"
                    : lt.equals("https") ? "https"
                    : (lt.equals("socks5") || lt.equals("socks")) ? "socks5"
                    : mapXrayType(lt);
            if (mapped == null || !m.containsKey("server")
                    || !m.containsKey("port")) {
                if (m.containsKey("type")) r.skipped++;
                continue;
            }
            try {
                int port = Integer.parseInt(m.get("port"));
                if (port <= 0 || port > 65535) { r.skipped++; continue; }
                if (mapXrayType(lt) != null) {
                    String method = m.getOrDefault("cipher",
                            m.getOrDefault("method", ""));
                    String sni = m.getOrDefault("servername",
                            m.getOrDefault("sni", ""));
                    boolean tls = "true".equalsIgnoreCase(
                            m.getOrDefault("tls", ""));
                    r.items.add(xrayFromFields(mapped, m.get("server"), port,
                            m.getOrDefault("name", ""),
                            m.getOrDefault("uuid", ""),
                            m.getOrDefault("password", ""), method, tls, sni,
                            m.getOrDefault("network", "")));
                } else {
                    ProxyItem it = new ProxyItem();
                    it.type = mapped; it.host = m.get("server");
                    it.port = port;
                    it.username = m.getOrDefault("username", "");
                    it.password = m.getOrDefault("password", "");
                    it.name = m.getOrDefault("name", "");
                    r.items.add(it);
                }
            } catch (NumberFormatException ignored) { r.skipped++; }
        }
        dedupe(r);
    }

    static String jsonStr(String s) {
        if (s == null) s = "";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 32) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        return sb.append('"').toString();
    }

    private static String jsonArray(List<String> values) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(jsonStr(values.get(i)));
        }
        return sb.append(']').toString();
    }
}
