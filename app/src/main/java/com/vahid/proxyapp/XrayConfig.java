package com.vahid.proxyapp;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * v1.18 Xray-only engine: converts the stored VLESS/VMess
 * outbound into an Xray-core config (AndroidLibXrayLite, the same
 * core family PattNG/v2rayNG use) with a local SOCKS inbound.
 * BondVpnService owns the TUN with our own forwarder: flows to
 * the server IP:port go direct bound to Wi-Fi/mobile in turn,
 * everything else goes to this SOCKS inbound. Pure Java.
 */
final class XrayConfig {

    static final int SOCKS_PORT = 10808;
    static final int HTTP_PORT = 10809;

    private XrayConfig() { }

    static boolean supports(Map<String, Object> outbound) {
        String t = XrayLink.str(outbound.get("type"));
        return t.equals("vless") || t.equals("vmess")
                || t.equals("trojan") || t.equals("shadowsocks");
    }

    /**
     * Build Xray JSON. serverAddress overrides the outbound address
     * with a resolved IP (SNI/Reality name stays in streamSettings),
     * so Xray never needs DNS for the server itself and the TUN
     * forwarder can route exactly that IP:port direct over both
     * links.
     */
    @SuppressWarnings("unchecked")
    static String build(Map<String, Object> o, String serverAddress)
            throws XrayLink.ConfigException {
        return build(o, serverAddress, false);
    }

    /**
     * v1.29: same outbound, no inbounds. Per-server real-delay
     * tests run several Xray instances in parallel; binding the
     * SOCKS/HTTP inbounds would collide between them (and with a
     * running connection), so the test config carries none.
     */
    static String buildTest(Map<String, Object> o, String serverAddress)
            throws XrayLink.ConfigException {
        return build(o, serverAddress, true);
    }

    private static String build(Map<String, Object> o,
            String serverAddress, boolean forTest)
            throws XrayLink.ConfigException {
        String type = XrayLink.str(o.get("type"));
        if (!supports(o)) {
            throw new XrayLink.ConfigException(
                    "این نوع کانفیگ با Xray پشتیبانی نمی‌شود");
        }
        String uuid = XrayLink.str(o.get("uuid"));
        if ((type.equals("vless") || type.equals("vmess")) && uuid.isEmpty()) {
            throw new XrayLink.ConfigException("کانفیگ UUID ندارد");
        }
        int port = 443;
        Object sp = o.get("server_port");
        if (sp instanceof Number) port = ((Number) sp).intValue();

        // Xray 26.x flat outbound settings (vnext removed).
        Map<String, Object> settings = new LinkedHashMap<>();
        settings.put("address", serverAddress);
        settings.put("port", port);
        if (type.equals("vless") || type.equals("vmess")) {
            settings.put("id", uuid);
        } else if (type.equals("trojan")) {
            settings.put("password", XrayLink.str(o.get("password")));
        } else if (type.equals("shadowsocks")) {
            settings.put("method", XrayLink.str(o.get("method")));
            settings.put("password", XrayLink.str(o.get("password")));
        }
        if (type.equals("vless")) {
            // v1.16: pass VLESS encryption (mlkem768x25519plus...)
            // verbatim to Xray; stored as a marker because the
            // internal outbound marker. JSON-imported
            // outbounds may carry it as plain "encryption".
            String enc = XrayLink.str(o.get("_xray_encryption"));
            if (enc.isEmpty()) enc = XrayLink.str(o.get("encryption"));
            settings.put("encryption", enc.isEmpty() ? "none" : enc);
            String flow = XrayLink.str(o.get("flow"));
            if (!flow.isEmpty()) settings.put("flow", flow);
        } else if (type.equals("vmess")) {
            Object aid = o.get("alter_id");
            settings.put("alterId", aid instanceof Number
                    ? ((Number) aid).intValue() : 0);
            String sec = XrayLink.str(o.get("security"));
            settings.put("security", sec.isEmpty() ? "auto" : sec);
        }

        Map<String, Object> proxy = new LinkedHashMap<>();
        proxy.put("tag", "proxy");
        proxy.put("protocol", type);
        proxy.put("settings", settings);
        proxy.put("streamSettings", streamSettings(o));

        Map<String, Object> socksIn = new LinkedHashMap<>();
        socksIn.put("tag", "socks-in");
        socksIn.put("listen", "127.0.0.1");
        socksIn.put("port", SOCKS_PORT);
        socksIn.put("protocol", "socks");
        Map<String, Object> socksSettings = new LinkedHashMap<>();
        socksSettings.put("auth", "noauth");
        socksSettings.put("udp", Boolean.TRUE);
        socksIn.put("settings", socksSettings);
        Map<String, Object> sniffing = new LinkedHashMap<>();
        sniffing.put("enabled", Boolean.TRUE);
        List<Object> destOverride = new ArrayList<>();
        destOverride.add("http");
        destOverride.add("tls");
        destOverride.add("quic");
        sniffing.put("destOverride", destOverride);
        sniffing.put("routeOnly", Boolean.TRUE); // v1.23: keep IP destination; sniffed domain only for routing, no Xray DNS per connection
        socksIn.put("sniffing", sniffing);

        Map<String, Object> direct = new LinkedHashMap<>();
        direct.put("tag", "direct");
        direct.put("protocol", "freedom");

        List<Object> inbounds = new ArrayList<>();
        if (!forTest) {
            inbounds.add(socksIn);
            inbounds.add(httpInbound());
        }
        List<Object> outbounds = new ArrayList<>();
        outbounds.add(proxy);
        outbounds.add(direct);

        Map<String, Object> log = new LinkedHashMap<>();
        log.put("loglevel", "warning");
        Map<String, Object> dns = new LinkedHashMap<>();
        List<Object> dnsServers = new ArrayList<>();
        dnsServers.add("8.8.8.8"); // v1.23: like proven net-bond v1.18. "localhost" made Go resolve via a dead local resolver, so sniffed-domain dials hung (ping OK, TCP to Xray 1/0, no output). In VPN mode our TUN intercepts :53 and forwards to the local resolver.
        dns.put("servers", dnsServers);
        dns.put("queryStrategy", "UseIPv4");
        Map<String, Object> stats = new LinkedHashMap<>();
        Map<String, Object> policy = new LinkedHashMap<>();
        Map<String, Object> system = new LinkedHashMap<>();
        system.put("statsOutboundUplink", Boolean.TRUE);
        system.put("statsOutboundDownlink", Boolean.TRUE);
        policy.put("system", system);

        Map<String, Object> root = new LinkedHashMap<>();
        root.put("log", log);
        root.put("dns", dns);
        root.put("stats", stats);
        root.put("policy", policy);
        root.put("inbounds", inbounds);
        root.put("outbounds", outbounds);
        root.put("routing", privateDirectRouting());
        return XrayLink.writeJson(root);
    }


    static Map<String, Object> httpInbound() {
        Map<String, Object> in = new LinkedHashMap<>();
        in.put("tag", "http-in");
        in.put("listen", "127.0.0.1");
        in.put("port", HTTP_PORT);
        in.put("protocol", "http");
        Map<String, Object> sniffing = new LinkedHashMap<>();
        sniffing.put("enabled", Boolean.TRUE);
        List<Object> destOverride = new ArrayList<>();
        destOverride.add("http"); destOverride.add("tls");
        sniffing.put("destOverride", destOverride);
        sniffing.put("routeOnly", Boolean.TRUE); // v1.23: keep IP destination; sniffed domain only for routing, no Xray DNS per connection
        in.put("sniffing", sniffing);
        return in;
    }

    /** Private/LAN destinations direct (explicit CIDRs, no geo files). */
    static Map<String, Object> privateDirectRouting() {
        Map<String, Object> rule = new LinkedHashMap<>();
        rule.put("type", "field");
        List<Object> ips = new ArrayList<>();
        for (String c : new String[]{"10.0.0.0/8", "172.16.0.0/12",
                "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"}) {
            ips.add(c);
        }
        rule.put("ip", ips);
        rule.put("outboundTag", "direct");
        List<Object> rules = new ArrayList<>();
        rules.add(rule);
        Map<String, Object> routing = new LinkedHashMap<>();
        routing.put("domainStrategy", "AsIs");
        routing.put("rules", rules);
        return routing;
    }

    private static Map<String, Object> wrapOutbound(
            Map<String, Object> proxy, boolean forTest) {
        Map<String, Object> socksIn = new LinkedHashMap<>();
        socksIn.put("tag", "socks-in");
        socksIn.put("listen", "127.0.0.1");
        socksIn.put("port", SOCKS_PORT);
        socksIn.put("protocol", "socks");
        Map<String, Object> ss = new LinkedHashMap<>();
        ss.put("auth", "noauth");
        ss.put("udp", Boolean.TRUE);
        socksIn.put("settings", ss);
        Map<String, Object> sniffing = new LinkedHashMap<>();
        sniffing.put("enabled", Boolean.TRUE);
        List<Object> destOverride = new ArrayList<>();
        destOverride.add("http"); destOverride.add("tls");
        destOverride.add("quic");
        sniffing.put("destOverride", destOverride);
        sniffing.put("routeOnly", Boolean.TRUE); // v1.23: keep IP destination; sniffed domain only for routing, no Xray DNS per connection
        socksIn.put("sniffing", sniffing);
        Map<String, Object> direct = new LinkedHashMap<>();
        direct.put("tag", "direct");
        direct.put("protocol", "freedom");
        List<Object> inbounds = new ArrayList<>();
        if (!forTest) {
            inbounds.add(socksIn);
            inbounds.add(httpInbound());
        }
        List<Object> outbounds = new ArrayList<>();
        outbounds.add(proxy);
        outbounds.add(direct);
        Map<String, Object> log = new LinkedHashMap<>();
        log.put("loglevel", "warning");
        Map<String, Object> dns = new LinkedHashMap<>();
        List<Object> dnsServers = new ArrayList<>();
        dnsServers.add("8.8.8.8"); // v1.23: like proven net-bond v1.18. "localhost" made Go resolve via a dead local resolver, so sniffed-domain dials hung (ping OK, TCP to Xray 1/0, no output). In VPN mode our TUN intercepts :53 and forwards to the local resolver.
        dns.put("servers", dnsServers);
        dns.put("queryStrategy", "UseIPv4");
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("log", log);
        root.put("dns", dns);
        root.put("inbounds", inbounds);
        root.put("outbounds", outbounds);
        root.put("routing", privateDirectRouting());
        return root;
    }

    /**
     * Xray config for http/https/socks5/wireguard items.
     * serverAddress = resolved server IP (TLS serverName keeps host).
     */
    static String buildForItem(ProxyItem it, String serverAddress)
            throws XrayLink.ConfigException {
        return buildForItem(it, serverAddress, false);
    }

    /** v1.29: no-inbound variant for per-server real-delay tests. */
    static String buildTestForItem(ProxyItem it, String serverAddress)
            throws XrayLink.ConfigException {
        return buildForItem(it, serverAddress, true);
    }

    private static String buildForItem(ProxyItem it,
            String serverAddress, boolean forTest)
            throws XrayLink.ConfigException {
        Map<String, Object> proxy = new LinkedHashMap<>();
        proxy.put("tag", "proxy");
        if (it.type.equals("wireguard")) {
            proxy.put("protocol", "wireguard");
            proxy.put("settings", it.wgXraySettings(serverAddress));
            return XrayLink.writeJson(wrapOutbound(proxy, forTest));
        }
        if (it.type.equals("socks5")) {
            proxy.put("protocol", "socks");
        } else if (it.type.equals("http") || it.type.equals("https")) {
            proxy.put("protocol", "http");
        } else {
            throw new XrayLink.ConfigException(
                    "این نوع با Xray ساخته نمی‌شود: " + it.type);
        }
        // Xray http/socks outbound: flat address/port (+user/pass).
        Map<String, Object> settings = new LinkedHashMap<>();
        settings.put("address", serverAddress);
        settings.put("port", it.port);
        if (it.username != null && !it.username.isEmpty()) {
            settings.put("user", it.username);
            settings.put("pass", it.password == null ? "" : it.password);
        }
        proxy.put("settings", settings);
        if (it.type.equals("https")) {
            Map<String, Object> stream = new LinkedHashMap<>();
            stream.put("network", "tcp");
            stream.put("security", "tls");
            Map<String, Object> tls = new LinkedHashMap<>();
            tls.put("serverName", it.host);
            stream.put("tlsSettings", tls);
            proxy.put("streamSettings", stream);
        }
        return XrayLink.writeJson(wrapOutbound(proxy, forTest));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> streamSettings(Map<String, Object> o) {
        Map<String, Object> ss = new LinkedHashMap<>();
        String network = "tcp";
        Map<String, Object> tr = o.get("transport") instanceof Map
                ? (Map<String, Object>) o.get("transport") : null;
        if (tr != null) {
            String t = XrayLink.str(tr.get("type")).toLowerCase(Locale.ROOT);
            if (!t.isEmpty()) network = t;
        }
        ss.put("network", network);
        if (network.equals("ws")) {
            Map<String, Object> ws = new LinkedHashMap<>();
            String path = XrayLink.str(tr.get("path"));
            ws.put("path", path.isEmpty() ? "/" : path);
            if (tr.get("headers") instanceof Map) {
                String host = XrayLink.str(
                        ((Map<?, ?>) tr.get("headers")).get("Host"));
                if (!host.isEmpty()) {
                    Map<String, Object> headers = new LinkedHashMap<>();
                    headers.put("Host", host);
                    ws.put("headers", headers);
                }
            }
            ss.put("wsSettings", ws);
        } else if (network.equals("grpc")) {
            Map<String, Object> grpc = new LinkedHashMap<>();
            grpc.put("serviceName", XrayLink.str(tr.get("service_name")));
            ss.put("grpcSettings", grpc);
        } else if (network.equals("xhttp")) {
            Map<String, Object> xh = new LinkedHashMap<>();
            String path = XrayLink.str(tr.get("path"));
            xh.put("path", path.isEmpty() ? "/" : path);
            String host = XrayLink.str(tr.get("host"));
            if (!host.isEmpty()) xh.put("host", host);
            String mode = XrayLink.str(tr.get("mode"));
            if (!mode.isEmpty()) xh.put("mode", mode);
            ss.put("xhttpSettings", xh);
        } else if (network.equals("httpupgrade")) {
            Map<String, Object> hu = new LinkedHashMap<>();
            String path = XrayLink.str(tr.get("path"));
            hu.put("path", path.isEmpty() ? "/" : path);
            String host = XrayLink.str(tr.get("host"));
            if (!host.isEmpty()) hu.put("host", host);
            ss.put("httpupgradeSettings", hu);
        } else if (network.equals("http")) {
            ss.put("network", "tcp");
        }

        Map<String, Object> tls = o.get("tls") instanceof Map
                ? (Map<String, Object>) o.get("tls") : null;
        if (tls == null) {
            ss.put("security", "none");
            return ss;
        }
        String sni = XrayLink.str(tls.get("server_name"));
        String fp = "";
        if (tls.get("utls") instanceof Map) {
            fp = XrayLink.str(((Map<?, ?>) tls.get("utls")).get("fingerprint"));
        }
        if (tls.get("reality") instanceof Map) {
            Map<?, ?> r = (Map<?, ?>) tls.get("reality");
            ss.put("security", "reality");
            Map<String, Object> reality = new LinkedHashMap<>();
            reality.put("serverName", sni);
            reality.put("fingerprint", fp.isEmpty() ? "chrome" : fp);
            reality.put("publicKey", XrayLink.str(r.get("public_key")));
            String sid = XrayLink.str(r.get("short_id"));
            if (!sid.isEmpty()) reality.put("shortId", sid);
            String spx = XrayLink.str(o.get("_spider_x"));
            if (spx.isEmpty()) spx = XrayLink.str(o.get("spider_x"));
            if (spx.isEmpty()) spx = XrayLink.str(o.get("spiderX"));
            reality.put("spiderX", spx.isEmpty() ? "/" : spx);
            ss.put("realitySettings", reality);
        } else {
            ss.put("security", "tls");
            Map<String, Object> tlsSettings = new LinkedHashMap<>();
            if (!sni.isEmpty()) tlsSettings.put("serverName", sni);
            if (Boolean.TRUE.equals(tls.get("insecure"))) {
                tlsSettings.put("allowInsecure", Boolean.TRUE);
            }
            if (!fp.isEmpty()) tlsSettings.put("fingerprint", fp);
            if (tls.get("alpn") instanceof List
                    && !((List<?>) tls.get("alpn")).isEmpty()) {
                tlsSettings.put("alpn", tls.get("alpn"));
            }
            ss.put("tlsSettings", tlsSettings);
        }
        return ss;
    }
}
