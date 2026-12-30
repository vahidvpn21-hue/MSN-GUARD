package com.vahid.proxyapp;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * DFT cover-traffic engine (v1.31). Real requests only:
 *  - UDP mode: DNS A queries to the selected provider (UDP/53).
 *  - HTTP mode: HTTP(S) GET toward the manual target host:port.
 *  - DoH mode: DNS-over-HTTPS POST to the selected provider.
 * Sockets are bound through the VpnService (protect + underlying
 * network) so cover traffic leaves OUTSIDE the TUN while the VPN
 * is up. Every failure is caught here: DFT can never kill or fake
 * the Xray connection state. Hard caps on burst size, interval,
 * timeouts and read size keep volume/battery sane.
 *
 * Use Host semantics (v1.32, documented honestly): HTTP cover
 * and the TCP/TLS reach test ALWAYS send a correct SNI (when
 * the name is a hostname) and an HTTP/1.1 Host header — v1.31
 * omitted both with Use Host off and the shared-vhost target
 * answered nothing («no HTTP response» on device). Use Host ON
 * forces the manual target host as SNI/Host even when IP دستی
 * is off and the provider endpoint is the connection target;
 * OFF uses the effective target host. Certificate name
 * verification always matches the SNI actually sent (skipped
 * only for IP-literal names, which cannot be SNI). DoH cover
 * keeps the provider SNI (required for its certificate) and
 * uses the manual host as Host header only when Use Host is on.
 */
public final class DftEngine {
    private DftEngine() {}

    /** Binds a socket outside the TUN (VpnService.protect). */
    public interface Binder {
        void bind(Socket s);
        void bind(DatagramSocket s);
    }

    public static final AtomicLong udpSent = new AtomicLong();
    public static final AtomicLong udpOk = new AtomicLong();
    public static final AtomicLong udpFail = new AtomicLong();
    public static final AtomicLong httpSent = new AtomicLong();
    public static final AtomicLong httpOk = new AtomicLong();
    public static final AtomicLong httpFail = new AtomicLong();
    public static final AtomicLong dohSent = new AtomicLong();
    public static final AtomicLong dohOk = new AtomicLong();
    public static final AtomicLong dohFail = new AtomicLong();
    public static volatile String lastErrorType = "";

    private static final SecureRandom RNG = new SecureRandom();
    private static volatile boolean coverAlive = false;
    private static volatile DftLogic.Settings coverSettings;
    private static Thread coverThread;

    public static boolean coverRunning() { return coverAlive; }

    // ------------------------------------------------------------ test
    public static final class TestResult {
        /** provider -> real UDP DNS ping ms (-1 = failed). */
        public final Map<String, Long> pings =
                new ConcurrentHashMap<>();
        public final List<String> lines = new ArrayList<>();
        public long pingOf(String provider) {
            Long v = pings.get(provider);
            return v == null ? -1 : v;
        }
    }

    /** Blocking real test; call from a background thread only.
     *  Every listed provider's ping = full UDP DNS query round
     *  trip (labelled), measured in parallel so one dead
     *  provider cannot stall the rest. */
    public static TestResult runTest(DftLogic.Settings s, Binder binder) {
        TestResult r = new TestResult();
        String qname = queryName(s);
        List<Thread> threads = new ArrayList<>();
        Map<String, String> errors = new ConcurrentHashMap<>();
        for (String provider : DftLogic.PROVIDERS) {
            Thread th = new Thread(() -> {
                try {
                    r.pings.put(provider, udpDnsPing(provider,
                            binder, qname, false));
                } catch (Throwable t) {
                    r.pings.put(provider, -1L);
                    errors.put(provider, errType(t));
                }
            }, "dft-ping-" + provider);
            th.setDaemon(true);
            threads.add(th);
            th.start();
        }
        for (Thread th : threads) {
            try { th.join(8000); }
            catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        for (String provider : DftLogic.PROVIDERS) {
            long ms = r.pingOf(provider);
            if (ms < 0)
                r.lines.add(DftLogic.providerLabel(provider)
                        + " (UDP DNS): ناموفق — "
                        + errors.getOrDefault(provider, "—"));
        }
        // Manual target TCP/TLS reachability.
        try {
            long ms = tcpTlsReach(s, binder);
            r.lines.add("مقصد " + s.effectiveTarget()
                    + " (TCP" + (s.effectiveTarget().port == 443
                            ? "/TLS" : "") + "): " + ms + " ms");
        } catch (Throwable t) {
            r.lines.add("مقصد " + s.effectiveTarget()
                    + ": ناموفق — " + errType(t));
        }
        if (s.udp) {
            long sel = r.pingOf(s.provider);
            r.lines.add("حالت UDP (" + DftLogic.providerLabel(s.provider)
                    + "): " + (sel >= 0 ? sel + " ms" : "ناموفق"));
        }
        if (s.http) {
            try {
                long ms = httpCover(s, binder, false);
                r.lines.add("حالت HTTP: " + ms + " ms");
            } catch (Throwable t) {
                r.lines.add("حالت HTTP: ناموفق — " + errType(t));
            }
        }
        if (s.doh) {
            if (!DftLogic.providerHasDoh(s.provider)) {
                r.lines.add("حالت DoH: برای "
                        + DftLogic.providerLabel(s.provider)
                        + " موجود نیست");
            } else {
                try {
                    long ms = dohQuery(s, binder, false);
                    r.lines.add("حالت DoH: " + ms + " ms");
                } catch (Throwable t) {
                    r.lines.add("حالت DoH: ناموفق — " + errType(t));
                }
            }
        }
        if (!s.udp && !s.http && !s.doh)
            r.lines.add("هیچ حالتی روشن نیست.");
        return r;
    }

    // ------------------------------------------------------------ cover
    public static synchronized void startCover(DftLogic.Settings s,
                                               Binder binder,
                                               BooleanSupplier connected) {
        coverSettings = s.copy();
        if (coverAlive) return; // refresh settings only
        udpSent.set(0); udpOk.set(0); udpFail.set(0);
        httpSent.set(0); httpOk.set(0); httpFail.set(0);
        dohSent.set(0); dohOk.set(0); dohFail.set(0);
        lastErrorType = "";
        coverAlive = true;
        coverThread = new Thread(() -> coverLoop(binder, connected),
                "dft-cover");
        coverThread.setDaemon(true);
        coverThread.start();
    }

    public static synchronized void stopCover() {
        coverAlive = false;
        if (coverThread != null) coverThread.interrupt();
        coverThread = null;
    }

    private static void coverLoop(Binder binder,
                                  BooleanSupplier connected) {
        while (coverAlive) {
            DftLogic.Settings s = coverSettings;
            if (s == null || !s.active) break;
            if (connected != null && !connected.getAsBoolean()) break;
            int burst = DftLogic.burstCount(s.force);
            for (int i = 0; i < burst && coverAlive; i++) {
                if (s.udp) {
                    try {
                        udpDnsPing(s.provider, binder, queryName(s), true);
                    } catch (Throwable t) { noteError(t); }
                }
                if (s.http && coverAlive) {
                    try { httpCover(s, binder, true); }
                    catch (Throwable t) { noteError(t); }
                }
                if (s.doh && coverAlive) {
                    try { dohQuery(s, binder, true); }
                    catch (Throwable t) { noteError(t); }
                }
                if (i + 1 < burst) sleepQuiet(250);
            }
            long wait = DftLogic.intervalMs(s.pulse);
            long end = System.currentTimeMillis() + wait;
            while (coverAlive && System.currentTimeMillis() < end) {
                if (connected != null && !connected.getAsBoolean())
                    break;
                sleepQuiet(200);
            }
        }
        coverAlive = false;
    }

    private static void sleepQuiet(long ms) {
        try { Thread.sleep(ms); }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void noteError(Throwable t) {
        lastErrorType = errType(t);
    }

    static String errType(Throwable t) {
        String m = t.getMessage();
        String base = t.getClass().getSimpleName();
        if (m == null || m.isEmpty()) return base;
        return DftLogic.maskError(base + ": " + m);
    }

    private static String queryName(DftLogic.Settings s) {
        DftLogic.Target t = s.effectiveTarget();
        return DftLogic.isIpLiteral(t.host) ? "example.com" : t.host;
    }

    // ------------------------------------------------------------ UDP DNS
    /** One real UDP DNS query round trip to the provider. */
    public static long udpDnsPing(String provider, Binder binder,
                                  String qname, boolean count)
            throws IOException {
        int id = RNG.nextInt(65536);
        byte[] query = DftLogic.buildDnsQuery(qname, id);
        if (query == null) throw new IOException("bad query name");
        IOException last = null;
        for (String ip : DftLogic.providerUdpIps(provider)) {
            if (count) udpSent.incrementAndGet();
            long t0 = System.nanoTime();
            try (DatagramSocket sock = new DatagramSocket()) {
                if (binder != null) binder.bind(sock);
                sock.setSoTimeout(3000);
                InetAddress addr = InetAddress.getByName(ip);
                sock.send(new DatagramPacket(query, query.length,
                        addr, 53));
                byte[] buf = new byte[2048];
                DatagramPacket resp = new DatagramPacket(buf, buf.length);
                sock.receive(resp);
                int rcode = DftLogic.dnsResponseRcode(
                        buf, resp.getLength(), id);
                if (rcode < 0) throw new IOException("bad DNS response");
                if (rcode != 0) throw new IOException("DNS rcode " + rcode);
                if (count) udpOk.incrementAndGet();
                return (System.nanoTime() - t0) / 1000000L;
            } catch (IOException e) {
                if (count) udpFail.incrementAndGet();
                last = e;
            }
        }
        throw last != null ? last : new IOException("UDP DNS failed");
    }

    /** Resolve a host through the provider's UDP DNS (so cover
     *  sockets never depend on TUN DNS); fall back to system. */
    private static InetAddress resolveCover(String provider,
                                            Binder binder, String host)
            throws IOException {
        if (DftLogic.isIpLiteral(host))
            return InetAddress.getByName(host);
        try {
            int id = RNG.nextInt(65536);
            byte[] query = DftLogic.buildDnsQuery(host, id);
            for (String ip : DftLogic.providerUdpIps(provider)) {
                try (DatagramSocket sock = new DatagramSocket()) {
                    if (binder != null) binder.bind(sock);
                    sock.setSoTimeout(2500);
                    sock.send(new DatagramPacket(query, query.length,
                            InetAddress.getByName(ip), 53));
                    byte[] buf = new byte[2048];
                    DatagramPacket resp =
                            new DatagramPacket(buf, buf.length);
                    sock.receive(resp);
                    InetAddress a = firstARecord(buf, resp.getLength());
                    if (a != null) return a;
                } catch (Throwable ignored) {}
            }
        } catch (Throwable ignored) {}
        return InetAddress.getByName(host);
    }

    static InetAddress firstARecord(byte[] msg, int len) {
        try {
            if (len < 12) return null;
            int qd = ((msg[4] & 0xFF) << 8) | (msg[5] & 0xFF);
            int an = DftLogic.dnsAnswerCount(msg, len);
            int o = 12;
            for (int i = 0; i < qd; i++) {
                o = skipName(msg, len, o);
                if (o < 0 || o + 4 > len) return null;
                o += 4;
            }
            for (int i = 0; i < an; i++) {
                o = skipName(msg, len, o);
                if (o < 0 || o + 10 > len) return null;
                int type = ((msg[o] & 0xFF) << 8) | (msg[o + 1] & 0xFF);
                int rdlen = ((msg[o + 8] & 0xFF) << 8)
                        | (msg[o + 9] & 0xFF);
                o += 10;
                if (o + rdlen > len) return null;
                if (type == 1 && rdlen == 4) {
                    return InetAddress.getByAddress(new byte[]{
                            msg[o], msg[o + 1], msg[o + 2], msg[o + 3]});
                }
                o += rdlen;
            }
        } catch (Throwable ignored) {}
        return null;
    }

    private static int skipName(byte[] msg, int len, int o) {
        while (o < len) {
            int l = msg[o] & 0xFF;
            if (l == 0) return o + 1;
            if ((l & 0xC0) == 0xC0) return o + 2 <= len ? o + 2 : -1;
            o += 1 + l;
        }
        return -1;
    }

    // ------------------------------------------------------------ TCP/TLS
    private static Socket connectCover(DftLogic.Settings s, Binder binder,
                                       String host, int port)
            throws IOException {
        InetAddress addr = resolveCover(s.provider, binder, host);
        Socket sock = new Socket();
        if (binder != null) binder.bind(sock);
        sock.setSoTimeout(3500);
        sock.connect(new InetSocketAddress(addr, port), 3500);
        return sock;
    }

    private static SSLSocket tlsOver(Socket sock, String sniHost,
                                     boolean verifyName)
            throws IOException {
        SSLSocketFactory f =
                (SSLSocketFactory) SSLSocketFactory.getDefault();
        SSLSocket ssl = (SSLSocket) f.createSocket(sock,
                sniHost != null ? sniHost : sock.getInetAddress()
                        .getHostAddress(),
                sock.getPort(), true);
        SSLParameters p = ssl.getSSLParameters();
        if (sniHost != null && !DftLogic.isIpLiteral(sniHost)) {
            List<javax.net.ssl.SNIServerName> names = new ArrayList<>();
            names.add(new SNIHostName(sniHost));
            p.setServerNames(names);
        } else {
            p.setServerNames(new ArrayList<>());
        }
        p.setEndpointIdentificationAlgorithm(verifyName ? "HTTPS" : null);
        ssl.setSSLParameters(p);
        ssl.setSoTimeout(3500);
        ssl.startHandshake();
        return ssl;
    }

    public static long tcpTlsReach(DftLogic.Settings s, Binder binder)
            throws IOException {
        DftLogic.Target t = s.effectiveTarget();
        long t0 = System.nanoTime();
        Socket sock = connectCover(s, binder, t.host, t.port);
        try {
            if (t.port == 443) {
                // v1.32: same SNI/verification as HTTP cover.
                String name = s.nameHost();
                SSLSocket ssl = tlsOver(sock, name,
                        !DftLogic.isIpLiteral(name));
                ssl.close();
            } else {
                sock.close();
            }
        } catch (IOException e) {
            try { sock.close(); } catch (Throwable ignored) {}
            throw e;
        }
        return (System.nanoTime() - t0) / 1000000L;
    }

    // ------------------------------------------------------------ HTTP
    /** Real HTTP(S) GET toward the manual target. Any HTTP status
     *  line counts as reached (cover traffic); the code is in the
     *  thrown message only on transport failure. */
    public static long httpCover(DftLogic.Settings s, Binder binder,
                                 boolean count) throws IOException {
        DftLogic.Target t = s.effectiveTarget();
        if (count) httpSent.incrementAndGet();
        long t0 = System.nanoTime();
        try {
            Socket sock = connectCover(s, binder, t.host, t.port);
            Socket io = sock;
            if (t.port == 443) {
                // v1.32: always correct SNI; verify against it.
                String name = s.nameHost();
                io = tlsOver(sock, name, !DftLogic.isIpLiteral(name));
            }
            try {
                StringBuilder req = new StringBuilder();
                req.append("GET / HTTP/1.1\r\n");
                // v1.32: Host header always (HTTP/1.1 requirement).
                req.append("Host: ").append(s.hostHeader())
                        .append("\r\n");
                req.append("User-Agent: ProxyLand-DFT\r\n");
                req.append("Accept: */*\r\n");
                int pad = DftLogic.padBytes(s.force);
                if (pad > 0) {
                    req.append("X-Pad: ");
                    for (int i = 0; i < pad; i++) req.append('a');
                    req.append("\r\n");
                }
                req.append("Connection: close\r\n\r\n");
                OutputStream out = io.getOutputStream();
                out.write(req.toString()
                        .getBytes(StandardCharsets.US_ASCII));
                out.flush();
                String head = readHead(io.getInputStream(), 4096);
                if (!head.startsWith("HTTP/"))
                    throw new IOException("no HTTP response");
            } finally {
                try { io.close(); } catch (Throwable ignored) {}
            }
            if (count) httpOk.incrementAndGet();
            return (System.nanoTime() - t0) / 1000000L;
        } catch (IOException e) {
            if (count) httpFail.incrementAndGet();
            throw e;
        }
    }

    // ------------------------------------------------------------ DoH
    /** Real DNS-over-HTTPS POST to the selected provider. */
    public static long dohQuery(DftLogic.Settings s, Binder binder,
                                boolean count) throws IOException {
        String host = DftLogic.providerDohHost(s.provider);
        if (host == null) {
            // Shatel/Asiatech publish no DoH endpoint (v1.33):
            // count honestly, never invent one.
            if (count) { dohSent.incrementAndGet();
                    dohFail.incrementAndGet(); }
            throw new IOException("DoH unavailable for provider");
        }
        int id = RNG.nextInt(65536);
        byte[] query = DftLogic.buildDnsQuery(queryName(s), id);
        if (query == null) throw new IOException("bad query name");
        if (count) dohSent.incrementAndGet();
        long t0 = System.nanoTime();
        try {
            Socket sock = connectCover(s, binder, host, 443);
            SSLSocket ssl = tlsOver(sock, host, true);
            try {
                String hostHeader = s.useHost
                        ? s.effectiveTarget().host : host;
                String head = "POST /dns-query HTTP/1.1\r\n"
                        + "Host: " + hostHeader + "\r\n"
                        + "Content-Type: application/dns-message\r\n"
                        + "Accept: application/dns-message\r\n"
                        + "User-Agent: ProxyLand-DFT\r\n"
                        + "Content-Length: " + query.length + "\r\n"
                        + "Connection: close\r\n\r\n";
                OutputStream out = ssl.getOutputStream();
                out.write(head.getBytes(StandardCharsets.US_ASCII));
                out.write(query);
                out.flush();
                byte[] resp = readAllCapped(ssl.getInputStream(), 8192);
                String text = new String(resp, StandardCharsets.ISO_8859_1);
                int split = text.indexOf("\r\n\r\n");
                if (split < 0 || !text.startsWith("HTTP/"))
                    throw new IOException("no HTTP response");
                String status = text.substring(0,
                        Math.min(text.length(), 40));
                if (!status.contains(" 200"))
                    throw new IOException("DoH " + status.trim());
                int bodyOff = split + 4;
                // Chunked bodies are not expected with Connection:
                // close from these providers; validate when the
                // body is a plain dns-message.
                if (resp.length - bodyOff >= 12) {
                    byte[] body = new byte[resp.length - bodyOff];
                    System.arraycopy(resp, bodyOff, body, 0, body.length);
                    int rcode = DftLogic.dnsResponseRcode(
                            body, body.length, id);
                    if (rcode != 0)
                        throw new IOException("DoH bad DNS answer");
                }
            } finally {
                try { ssl.close(); } catch (Throwable ignored) {}
            }
            if (count) dohOk.incrementAndGet();
            return (System.nanoTime() - t0) / 1000000L;
        } catch (IOException e) {
            if (count) dohFail.incrementAndGet();
            throw e;
        }
    }

    private static String readHead(InputStream in, int cap)
            throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] buf = new byte[1024];
        while (b.size() < cap) {
            int n = in.read(buf, 0, Math.min(buf.length, cap - b.size()));
            if (n < 0) break;
            b.write(buf, 0, n);
            String s = b.toString("ISO-8859-1");
            if (s.contains("\r\n\r\n")) break;
        }
        return b.toString("ISO-8859-1");
    }

    private static byte[] readAllCapped(InputStream in, int cap)
            throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] buf = new byte[2048];
        while (b.size() < cap) {
            int n = in.read(buf, 0, Math.min(buf.length, cap - b.size()));
            if (n < 0) break;
            b.write(buf, 0, n);
        }
        return b.toByteArray();
    }
}
