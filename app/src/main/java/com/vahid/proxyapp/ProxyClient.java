package com.vahid.proxyapp;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Direct proxy handshake for ping/speed tests (before VPN starts).
 * HTTP/HTTPS = CONNECT, SOCKS5 = greeting+auth+CONNECT.
 * Ping = full request through proxy to generate_204 (real, labelled).
 * Speed = download through proxy, bytes actually received.
 */
final class ProxyClient {
    private ProxyClient() {}

    static Socket connectThrough(ProxyItem p, String dstHost, int dstPort,
                                 int timeoutMs) throws IOException {
        Socket s = new Socket();
        s.setTcpNoDelay(true);
        s.connect(new InetSocketAddress(p.host, p.port), timeoutMs);
        s.setSoTimeout(timeoutMs);
        if (p.type.equals("https")) {
            SSLSocketFactory f = (SSLSocketFactory) SSLSocketFactory.getDefault();
            SSLSocket tls = (SSLSocket) f.createSocket(s, p.host, p.port, true);
            tls.setSoTimeout(timeoutMs);
            tls.startHandshake();
            s = tls;
        }
        if (p.type.equals("socks5")) socksHandshake(s, p, dstHost, dstPort);
        else httpConnect(s, p, dstHost, dstPort);
        return s;
    }

    private static void httpConnect(Socket s, ProxyItem p,
                                    String dstHost, int dstPort) throws IOException {
        OutputStream out = s.getOutputStream();
        StringBuilder req = new StringBuilder();
        req.append("CONNECT ").append(dstHost).append(':').append(dstPort)
                .append(" HTTP/1.1\r\nHost: ").append(dstHost).append(':')
                .append(dstPort).append("\r\nProxy-Connection: keep-alive\r\n");
        if (p.username != null && !p.username.isEmpty()) {
            String cred = Base64.getEncoder().encodeToString(
                    (p.username + ":" + (p.password == null ? "" : p.password))
                            .getBytes(StandardCharsets.UTF_8));
            req.append("Proxy-Authorization: Basic ").append(cred).append("\r\n");
        }
        req.append("\r\n");
        out.write(req.toString().getBytes(StandardCharsets.US_ASCII));
        out.flush();
        String head = readHead(s.getInputStream());
        if (!head.contains(" 200")) {
            throw new IOException("proxy CONNECT: "
                    + head.split("\\r?\\n")[0]);
        }
    }

    private static void socksHandshake(Socket s, ProxyItem p,
                                       String dstHost, int dstPort) throws IOException {
        OutputStream out = s.getOutputStream();
        InputStream in = s.getInputStream();
        boolean auth = p.username != null && !p.username.isEmpty();
        out.write(auth ? new byte[]{5, 2, 0, 2} : new byte[]{5, 1, 0});
        out.flush();
        byte[] g = readN(in, 2);
        if (g[0] != 5) throw new IOException("socks greeting");
        if (g[1] == 2) {
            byte[] u = p.username.getBytes(StandardCharsets.UTF_8);
            byte[] pw = (p.password == null ? "" : p.password)
                    .getBytes(StandardCharsets.UTF_8);
            out.write(1); out.write(u.length); out.write(u);
            out.write(pw.length); out.write(pw); out.flush();
            byte[] a = readN(in, 2);
            if (a[1] != 0) throw new IOException("socks auth failed");
        } else if (g[1] != 0) {
            throw new IOException("socks no acceptable method");
        }
        byte[] hostBytes = dstHost.getBytes(StandardCharsets.US_ASCII);
        out.write(5); out.write(1); out.write(0); out.write(3);
        out.write(hostBytes.length); out.write(hostBytes);
        out.write((dstPort >> 8) & 0xFF); out.write(dstPort & 0xFF);
        out.flush();
        byte[] h = readN(in, 4);
        if (h[1] != 0) throw new IOException("socks connect " + h[1]);
        if (h[3] == 1) readN(in, 4);
        else if (h[3] == 4) readN(in, 16);
        else if (h[3] == 3) readN(in, readN(in, 1)[0] & 0xFF);
        readN(in, 2);
    }

    private static byte[] readN(InputStream in, int n) throws IOException {
        byte[] b = new byte[n];
        int got = 0;
        while (got < n) {
            int r = in.read(b, got, n - got);
            if (r < 0) throw new IOException("eof");
            got += r;
        }
        return b;
    }

    private static String readHead(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        int state = 0;
        while (sb.length() < 8192) {
            int c = in.read();
            if (c < 0) break;
            sb.append((char) c);
            if (state == 0 && c == '\r') state = 1;
            else if (state == 1 && c == '\n') state = 2;
            else if (state == 2 && c == '\r') state = 3;
            else if (state == 3 && c == '\n') break;
            else state = 0;
        }
        return sb.toString();
    }

    /** TCP connect time to the server endpoint ms, or -2 (TCPing). */
    static long tcpPing(ProxyItem p) {
        long t0 = System.currentTimeMillis();
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(p.host, p.port), 8000);
            return Math.max(1, System.currentTimeMillis() - t0);
        } catch (Throwable e) {
            return -2;
        }
    }

    /**
     * Real-delay ping ms, or -2. HTTP/SOCKS: through the proxy.
     * Xray types/WireGuard: endpoint TCP/resolve only (a
     * through test needs the core running; labelled in settings).
     */
    static long ping(ProxyItem p) {
        long t0 = System.currentTimeMillis();
        try {
            if (p.isXrayType()) return tcpPing(p);
            if (p.type.equals("wireguard")) {
                InetAddress.getByName(p.host);
                return Math.max(1, System.currentTimeMillis() - t0);
            }
            try (Socket s = connectThrough(p,
                    "connectivitycheck.gstatic.com", 80, 8000)) {
                OutputStream out = s.getOutputStream();
                out.write(("GET /generate_204 HTTP/1.1\r\n"
                        + "Host: connectivitycheck.gstatic.com\r\n"
                        + "Connection: close\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                out.flush();
                String head = readHead(s.getInputStream());
                if (!head.contains("204") && !head.contains("200")) return -2;
                return Math.max(1, System.currentTimeMillis() - t0);
            }
        } catch (Throwable e) {
            return -2;
        }
    }

    /** Download speed Mbps through proxy, or -1 on failure. ~2MB, capped 10s. */
    static double speedMbps(ProxyItem p) {
        if (p.type.equals("wireguard") || p.isXrayType()) return -1;
        try (Socket s = connectThrough(p, "speed.cloudflare.com", 80, 8000)) {
            s.setSoTimeout(10000);
            OutputStream out = s.getOutputStream();
            out.write(("GET /__down?bytes=2000000 HTTP/1.1\r\n"
                    + "Host: speed.cloudflare.com\r\n"
                    + "Connection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            out.flush();
            InputStream in = s.getInputStream();
            String head = readHead(in);
            if (!head.contains("200")) return -1;
            byte[] buf = new byte[16384];
            long bytes = 0;
            long t0 = System.currentTimeMillis();
            long deadline = t0 + 10000;
            int n;
            while ((n = in.read(buf)) > 0) {
                bytes += n;
                if (System.currentTimeMillis() > deadline) break;
            }
            double sec = Math.max(0.05,
                    (System.currentTimeMillis() - t0) / 1000.0);
            if (bytes < 50000) return -1;
            return bytes * 8.0 / sec / 1_000_000.0;
        } catch (Throwable e) {
            return -1;
        }
    }
}
