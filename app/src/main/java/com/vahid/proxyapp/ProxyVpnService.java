package com.vahid.proxyapp;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;
import android.content.SharedPreferences;
import org.json.JSONArray;
import org.json.JSONObject;
import android.util.Log;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;


/**
 * پروکسی‌لند v1.5 engine: Xray ONLY (sing-box removed; both cores
 * are gomobile with the same go.Seq and cannot coexist, proven in
 * net-bond v1.15-v1.18).
 *
 * VPN mode: this service owns the TUN with our own forwarder.
 * Flows to the selected server IP:port go direct (protect()ed) —
 * Xray's own dials enter the TUN because our package is included,
 * hit that rule, and leave directly. Everything else goes to
 * Xray's local SOCKS inbound. LAN/private direct, DNS via the
 * phone's local resolver, QUIC (UDP/443) dropped so apps fall
 * back to TCP. Per-app split tunneling: user-excluded packages
 * are added with addDisallowedApplication and bypass the VPN.
 *
 * Proxy mode: no TUN, no VPN permission. Xray exposes local
 * SOCKS 127.0.0.1:10808 + HTTP 127.0.0.1:10809 for other apps
 * that accept a proxy. Only apps set to use it are proxied.
 *
 */
public class ProxyVpnService extends VpnService {
    private static final String TAG = "ProxyLand";
    private static final String ACTION_START = "com.vahid.proxyapp.START";
    private static final String ACTION_STOP = "com.vahid.proxyapp.STOP";

    public interface Listener {
        void onStarted();
        void onFailed(String message);
        void onStopped();
    }

    public static volatile Listener listener;
    public static volatile boolean running;
    public static volatile boolean proxyMode;
    public static volatile long startedAt;
    public static volatile String lastError = "";
    public static volatile String engineDiag = "";
    public static volatile int activeMtu = TunLogic.MTU_DEFAULT;
    public static volatile String stage = "";
    public static volatile long lastHeartbeat;
    public static volatile int peakTcp, peakUdp;
    private PowerManager.WakeLock wakeLock;
    public static final AtomicLong totalUp = new AtomicLong();
    public static final AtomicLong totalDown = new AtomicLong();
    // v1.19 Xray-path diagnostics (ping OK but no output):
    public static final AtomicLong dnsQueries = new AtomicLong();
    public static final AtomicLong dnsAnswers = new AtomicLong();
    public static final AtomicLong socksTcpAttempt = new AtomicLong();
    public static final AtomicLong socksTcpOk = new AtomicLong();
    public static volatile String xrayLog = "";
    public static final AtomicLong socksTcpFail = new AtomicLong();
    // v1.24: per-path bytes. Combined totals could not tell whether
    // the server itself stayed silent (direct/server flow down ~0)
    // or data reached Xray but not the app (SOCKS down ~0).
    public static final AtomicLong socksUp = new AtomicLong();
    public static final AtomicLong socksDown = new AtomicLong();
    public static final AtomicLong directUp = new AtomicLong();
    public static final AtomicLong directDown = new AtomicLong();
    public static final AtomicLong retransmits = new AtomicLong();
    public static volatile String configShape = "";
    public static volatile String lastSocksError = "";
    public static volatile String dnsUsed = "";

    // Pending start request (secrets never go in Intent extras).
    private static volatile ProxyItem pendingItem;
    private static volatile boolean pendingProxyMode;
    private static volatile List<String> pendingExcluded =
            Collections.emptyList();

    public static boolean isRunning() { return running; }

    // v1.31 DFT: cover traffic runs from this service so its
    // sockets get protect()+bindSocket() outside the TUN.
    private static volatile ProxyVpnService instance;

    public static DftEngine.Binder dftBinder() {
        final ProxyVpnService svc = instance;
        if (svc == null) return null;
        return new DftEngine.Binder() {
            @Override public void bind(Socket sock) {
                svc.bindDirect(sock);
            }
            @Override public void bind(DatagramSocket sock) {
                svc.bindDirect(sock);
            }
        };
    }

    /** Called by the UI after DFT settings change. */
    public static void refreshDft() {
        ProxyVpnService svc = instance;
        if (svc != null) svc.applyDft();
        else if (!loadDftSettings(null).active) DftEngine.stopCover();
    }

    static DftLogic.Settings loadDftSettings(Context ctx) {
        java.util.Map<String, String> m = new java.util.HashMap<>();
        if (ctx != null) {
            SharedPreferences p = ctx.getSharedPreferences(
                    "proxyapp", MODE_PRIVATE);
            for (String k : DftLogic.KEYS) {
                String v = p.getString(k, null);
                if (v != null) m.put(k, v);
            }
        }
        return DftLogic.Settings.fromMap(m);
    }

    private void applyDft() {
        try {
            DftLogic.Settings s = loadDftSettings(this);
            if (s.active && running) {
                DftEngine.startCover(s, dftBinder(),
                        () -> running);
            } else if (!s.active) {
                DftEngine.stopCover();
            }
        } catch (Throwable t) {
            // DFT must never break the Xray connection.
            DftEngine.lastErrorType = DftEngine.errType(t);
        }
    }

    public static void startVpn(Context ctx, ProxyItem item,
                                List<String> excludedApps) {
        stopMainEngine(ctx);
        pendingItem = item;
        pendingProxyMode = false;
        pendingExcluded = excludedApps == null
                ? Collections.emptyList() : new ArrayList<>(excludedApps);
        saveRunState(ctx, false, pendingExcluded);
        Intent i = new Intent(ctx, ProxyVpnService.class);
        i.setAction(ACTION_START);
        startSvc(ctx, i);
    }

    /** Never let a service-start failure crash the app (v1.4). */
    private static void startSvc(Context ctx, Intent i) {
        try {
            if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i);
            else ctx.startService(i);
        } catch (Throwable t) {
            lastError = "شروع سرویس نشد: " + t;
            App.recordCrash(ctx, Thread.currentThread(), t);
            if (listener != null) listener.onFailed(lastError);
        }
    }

    public static void startProxy(Context ctx, ProxyItem item) {
        stopMainEngine(ctx);
        pendingItem = item;
        pendingProxyMode = true;
        saveRunState(ctx, true, Collections.emptyList());
        pendingExcluded = Collections.emptyList();
        Intent i = new Intent(ctx, ProxyVpnService.class);
        i.setAction(ACTION_START);
        startSvc(ctx, i);
    }

    private static void saveRunState(Context ctx, boolean proxy,
                                     List<String> excluded) {
        try {
            StringBuilder b = new StringBuilder();
            for (String e : excluded) { if (b.length() > 0) b.append(','); b.append(e); }
            ctx.getSharedPreferences("proxyapp", MODE_PRIVATE).edit()
                    .putBoolean("run_active", true)
                    .putBoolean("run_proxy_mode", proxy)
                    .putString("run_excluded", b.toString()).commit();
        } catch (Throwable ignored) {}
    }

    /** vahidng: one VPN engine at a time. */
    static void stopMainEngine(Context ctx) {
        try {
            Intent i = new Intent();
            i.setClassName(ctx, "com.msnguard.vpn.MsnGuardVpnService");
            i.setAction("com.msnguard.vpn.DISCONNECT");
            ctx.startService(i);
        } catch (Exception ignored) {}
    }

    public static void stopService(Context ctx) {
        try {
            ctx.getSharedPreferences("proxyapp", MODE_PRIVATE).edit()
                    .putBoolean("run_active", false).commit();
        } catch (Throwable ignored) {}
        Intent i = new Intent(ctx, ProxyVpnService.class);
        i.setAction(ACTION_STOP);
        try { ctx.startService(i); }
        catch (Throwable t) {
            // Background start restrictions must not crash stop.
            try { ctx.startForegroundService(i); }
            catch (Throwable ignored) { running = false; }
        }
    }

    private ParcelFileDescriptor tun;
    private FileOutputStream tunOut;
    private final Object tunLock = new Object();
    private volatile boolean alive;
    private final Map<String, TcpFlow> tcpFlows = new ConcurrentHashMap<>();
    private final Map<String, UdpFlow> udpFlows = new ConcurrentHashMap<>();
    private ExecutorService pool; // TCP flows only (v1.21)
    private ExecutorService udpPool;
    private ExecutorService dnsPool;
    private static Process xrayProcess;
    private static boolean xrayEnvInit;
    private Set<String> srvIps = Collections.emptySet();
    private int srvPort, socksPort;
    private static final int KIND_DIRECT = 0, KIND_SOCKS = 1,
            KIND_DNS = 2, KIND_SOCKS_UDP = 3;

    @Override public int onStartCommand(Intent intent, int flags,
                                        int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopAll();
            stopSelf();
            if (listener != null) listener.onStopped();
            return START_NOT_STICKY;
        }
        if (!running) {
            ProxyItem item = pendingItem;
            boolean proxy = pendingProxyMode;
            List<String> excluded = pendingExcluded;
            if (item == null) {
                // Process was killed and system restarted us
                // (START_STICKY): reload the user's selection.
                Object[] restored = restoreRunState();
                if (restored != null) {
                    item = (ProxyItem) restored[0];
                    proxy = (Boolean) restored[1];
                    //noinspection unchecked
                    excluded = (List<String>) restored[2];
                    stage("restart-reload");
                }
            }
            try {
                goForeground(proxy);
            } catch (Throwable t) {
                lastError = "سرویس پیش‌زمینه نشد: " + t;
                App.recordCrash(this, Thread.currentThread(), t);
                if (listener != null) listener.onFailed(lastError);
                stopSelf();
                return START_NOT_STICKY;
            }
            final ProxyItem fItem = item;
            final boolean fProxy = proxy;
            final List<String> fExcluded = excluded;
            Thread th = new Thread(
                    () -> startEngine(fItem, fProxy, fExcluded),
                    "engine-start");
            th.setDaemon(true);
            th.start();
        }
        return START_STICKY;
    }

    @Override public void onRevoke() {
        stage("revoked-by-system");
        try { stopAll(); } catch (Throwable ignored) {}
        stopSelf();
    }
    @Override public void onDestroy() {
        if (instance == this) instance = null;
        if (running) stage("service-destroyed-while-running");
        try { stopAll(); } catch (Throwable ignored) {}
        super.onDestroy();
    }

    private void stage(String name) {
        stage = name;
        lastHeartbeat = System.currentTimeMillis();
        try {
            getSharedPreferences("proxyapp", MODE_PRIVATE).edit()
                    .putString("engine_stage", name + " @ " + lastHeartbeat)
                    .commit();
        } catch (Throwable ignored) {}
    }

    private Object[] restoreRunState() {
        try {
            SharedPreferences p = getSharedPreferences("proxyapp", MODE_PRIVATE);
            if (!p.getBoolean("run_active", false)) return null;
            JSONArray arr = new JSONArray(p.getString("items", "[]"));
            // v1.22 migration: stored items of unsupported types
            // are dropped; selection follows the same remap as
            // the main screen, so a restart never revives them.
            boolean[] kept = new boolean[arr.length()];
            List<ProxyItem> items = new ArrayList<>();
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.getJSONObject(i);
                if (!ProxyItem.isSupportedType(
                        o.optString("type", "http"))) continue;
                kept[i] = true;
                ProxyItem it = new ProxyItem();
                it.type = o.optString("type", "http");
                it.name = o.optString("name", "");
                it.host = o.optString("host", "");
                it.port = o.optInt("port", 0);
                it.username = o.optString("username", "");
                it.password = o.optString("password", "");
                it.wgConf = o.optString("wgConf", "");
                it.raw = o.optString("raw", "");
                it.security = o.optString("security", "");
                items.add(it);
            }
            int sel = ProxyItem.migratedSelection(kept,
                    p.getInt("selected", 0));
            if (sel < 0 || sel >= items.size()) return null;
            ProxyItem it = items.get(sel);
            List<String> excluded = new ArrayList<>();
            String ex = p.getString("run_excluded", "");
            if (ex != null && !ex.isEmpty())
                for (String e : ex.split(",")) excluded.add(e);
            return new Object[]{it, p.getBoolean("run_proxy_mode", false),
                    excluded};
        } catch (Throwable t) {
            Log.w(TAG, "restore", t);
            return null;
        }
    }

    private void startEngine(ProxyItem item, boolean proxy,
                             List<String> excluded) {
        try {
            stage("engine-start");
            if (item == null) throw new Exception("پروکسی انتخاب نشده");
            if (!ProxyItem.isSupportedType(item.type))
                throw new Exception("این نوع کانفیگ پشتیبانی نمی‌شود");
            proxyMode = proxy;
            totalUp.set(0); totalDown.set(0);
            dnsQueries.set(0); dnsAnswers.set(0);
            socksTcpAttempt.set(0); socksTcpOk.set(0); socksTcpFail.set(0); xrayLog = "";
            socksUp.set(0); socksDown.set(0); directUp.set(0); directDown.set(0);
            retransmits.set(0); dnsCacheMap.clear();
            lastSocksError = ""; dnsUsed = ""; dnsCache = null;
            lastError = "";
            startXray(item);
            engineDiag = "موتور: Xray (بدون sing-box)";
            stage("xray-up");
            if (!proxy) establishTun(excluded);
            stage(proxy ? "proxy-running" : "tun-established");
            acquireWakeLock();
            startHeartbeat();
            running = true;
            startedAt = System.currentTimeMillis();
            applyDft(); // v1.31: no-op while DFT is off (default)
            try { goForeground(proxy); } catch (Throwable ignored) {}
            if (listener != null) listener.onStarted();
        } catch (Throwable t) {
            String msg = String.valueOf(
                    t.getMessage() == null ? t : t.getMessage());
            if (t instanceof UnsatisfiedLinkError) {
                msg = "هسته Xray روی این گوشی (غیر arm64) کار نمی‌کند";
            } else if (msg.length() > 200) {
                msg = msg.substring(0, 200) + "…";
            }
            lastError = msg;
            Log.e(TAG, "start", t);
            App.recordCrash(this, Thread.currentThread(), t);
            stopAll();
            stopSelf();
            if (listener != null) listener.onFailed("اتصال نشد: " + msg);
        }
    }

    private void acquireWakeLock() {
        try {
            PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK,
                    "proxyland:vpn");
            wakeLock.setReferenceCounted(false);
            wakeLock.acquire();
        } catch (Throwable ignored) {}
    }

    private void startHeartbeat() {
        Thread t = new Thread(() -> {
            int grace = 0;
            while (alive || running || grace++ < 3) {
                lastHeartbeat = System.currentTimeMillis();
                try {
                    getSharedPreferences("proxyapp", MODE_PRIVATE).edit()
                            .putLong("engine_heartbeat", lastHeartbeat)
                            .putInt("peak_tcp", peakTcp)
                            .putInt("peak_udp", peakUdp).apply();
                } catch (Throwable ignored) {}
                sleep(5000);
            }
        }, "heartbeat");
        t.setDaemon(true);
        t.start();
    }

    /** vahidng: Xray runs as the bundled libxray.so process (the same
     *  binary this app already ships), because the gomobile Xray AAR's
     *  libgojni.so/go.Seq cannot coexist with Psiphon's. */
    static synchronized void ensureXrayEnv(Context ctx) {
        java.io.File dir = new java.io.File(ctx.getFilesDir(), "xray");
        //noinspection ResultOfMethodCallIgnored
        dir.mkdirs();
        xrayEnvInit = true;
    }

    private static Process launchXray(Context ctx, String json,
            String name) throws Exception {
        java.io.File dir = new java.io.File(ctx.getFilesDir(), "xray");
        //noinspection ResultOfMethodCallIgnored
        dir.mkdirs();
        java.io.File cfg = new java.io.File(dir, name);
        try (java.io.FileOutputStream out =
                new java.io.FileOutputStream(cfg)) {
            out.write(json.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        java.io.File bin = new java.io.File(
                ctx.getApplicationInfo().nativeLibraryDir, "libxray.so");
        if (!bin.exists()) throw new Exception("هسته Xray پیدا نشد");
        ProcessBuilder pb = new ProcessBuilder(
                bin.getAbsolutePath(), "run", "-c", cfg.getAbsolutePath());
        pb.directory(dir);
        pb.redirectErrorStream(true);
        pb.environment().put("HOME", ctx.getFilesDir().getAbsolutePath());
        pb.environment().put("XRAY_LOCATION_ASSET", dir.getAbsolutePath());
        Process proc = pb.start();
        Thread drain = new Thread(() -> {
            try (java.io.BufferedReader r = new java.io.BufferedReader(
                    new java.io.InputStreamReader(proc.getInputStream()))) {
                String line;
                while ((line = r.readLine()) != null) {
                    String s = sanitizeLog(line);
                    if (!s.isEmpty()) {
                        String cur = xrayLog;
                        xrayLog = cur.isEmpty() ? s : cur + " | " + s;
                        if (xrayLog.length() > 400)
                            xrayLog = xrayLog.substring(xrayLog.length() - 400);
                    }
                }
            } catch (Throwable ignored) { }
        }, "proxyland-xray-log");
        drain.setDaemon(true);
        drain.start();
        return proc;
    }

    private static final java.util.concurrent.Semaphore PING_SEM =
            new java.util.concurrent.Semaphore(4);

    /** Real-delay test: run this config in its own libxray process
     *  with a private SOCKS inbound, then time a real HTTPS request
     *  through it. Returns ms or -1. */
    static long measureDelay(Context ctx, String testJson) {
        Process proc = null;
        boolean acquired = false;
        try {
            PING_SEM.acquire();
            acquired = true;
            int port;
            try (java.net.ServerSocket ss = new java.net.ServerSocket(0)) {
                port = ss.getLocalPort();
            }
            org.json.JSONObject root = new org.json.JSONObject(testJson);
            org.json.JSONArray inbounds = new org.json.JSONArray();
            org.json.JSONObject socks = new org.json.JSONObject();
            socks.put("tag", "ping-socks");
            socks.put("listen", "127.0.0.1");
            socks.put("port", port);
            socks.put("protocol", "socks");
            socks.put("settings", new org.json.JSONObject()
                    .put("auth", "noauth").put("udp", false));
            inbounds.put(socks);
            root.put("inbounds", inbounds);
            proc = launchXray(ctx, root.toString(), "ping-" + port + ".json");
            long deadline = System.currentTimeMillis() + 6000;
            boolean up = false;
            while (System.currentTimeMillis() < deadline && proc.isAlive()) {
                try (Socket s = new Socket()) {
                    s.connect(new InetSocketAddress("127.0.0.1", port), 400);
                    up = true;
                    break;
                } catch (Throwable e) { Thread.sleep(100); }
            }
            if (!up) return -1;
            java.net.Proxy proxy = new java.net.Proxy(
                    java.net.Proxy.Type.SOCKS,
                    new InetSocketAddress("127.0.0.1", port));
            long t0 = System.nanoTime();
            java.net.HttpURLConnection c = (java.net.HttpURLConnection)
                    new java.net.URL("https://api.ip.sb/geoip")
                            .openConnection(proxy);
            c.setConnectTimeout(8000);
            c.setReadTimeout(8000);
            c.setRequestProperty("User-Agent", "vahidng");
            int code = c.getResponseCode();
            try (InputStream in = c.getInputStream()) {
                byte[] buf = new byte[4096];
                while (in.read(buf) > 0) { }
            }
            long ms = (System.nanoTime() - t0) / 1000000L;
            return code >= 200 && code < 400 && ms > 0 ? ms : -1;
        } catch (Throwable e) {
            return -1;
        } finally {
            if (proc != null) {
                try { proc.destroy(); } catch (Throwable ignored) { }
            }
            if (acquired) PING_SEM.release();
        }
    }

    private void startXray(ProxyItem item) throws Exception {
        List<String> ips = resolve(item.host);
        if (ips.isEmpty()) throw new Exception("DNS سرور نشد");
        String address = ips.get(0);
        String xrayJson;
        if (item.isXrayType()) {
            XrayLink.Parsed parsed = XrayLink.isStored(item.raw)
                    ? XrayLink.parseStored(item.raw)
                    : XrayLink.importInput(item.raw);
            Map<String, Object> outbound =
                    XrayLink.firstOutbound(parsed.fullJson);
            configShape = parsed.shape == null ? "" : parsed.shape;
            xrayJson = XrayConfig.build(outbound, address);
        } else {
            configShape = item.type + " (بدون XrayLink)";
            xrayJson = XrayConfig.buildForItem(item, address);
        }
        ensureXrayEnv(getApplicationContext());
        stopXray();
        xrayProcess = launchXray(getApplicationContext(), xrayJson,
                "proxyland.json");
        socksPort = XrayConfig.SOCKS_PORT;
        if (!xrayProcess.isAlive() || !waitSocks()) {
            stopXray();
            throw new Exception("هسته Xray شروع نشد");
        }
        srvIps = new HashSet<>(ips);
        srvPort = item.port;
    }

    private List<String> resolve(String host) {
        List<String> ips = new ArrayList<>();
        try {
            for (InetAddress a : InetAddress.getAllByName(host)) {
                if (a.getAddress().length == 4) ips.add(a.getHostAddress());
            }
        } catch (Throwable t) {
            Log.w(TAG, "resolve", t);
        }
        return ips;
    }

    private boolean waitSocks() {
        for (int i = 0; i < 50; i++) {
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress("127.0.0.1",
                        XrayConfig.SOCKS_PORT), 500);
                return true;
            } catch (Throwable ignored) {
                try { Thread.sleep(100); }
                catch (InterruptedException e) { return false; }
            }
        }
        return false;
    }

    /** Strip IPs, UUIDs and domain-like tokens from a core log line. */
    static String sanitizeLog(String line) {
        if (line == null) return "";
        String s = line.replaceAll("\\u001B\\[[0-9;]*m", "");
        s = s.replaceAll("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "<id>");
        s = s.replaceAll("\\b\\d{1,3}(\\.\\d{1,3}){3}(:\\d+)?\\b", "<ip>");
        s = s.replaceAll("\\b([a-zA-Z0-9-]+\\.)+[a-zA-Z]{2,}(:\\d+)?\\b", "<host>");
        if (s.length() > 160) s = s.substring(s.length() - 160);
        return s.trim();
    }

    private synchronized void stopXray() {
        if (xrayProcess != null) {
            try { xrayProcess.destroy(); } catch (Throwable ignored) {}
            xrayProcess = null;
        }
    }

    /** v1.24: non-VPN underlying networks, Wi-Fi first (net-bond). */
    private List<Network> underlyingNetworks() {
        List<Network> wifi = new ArrayList<>(), rest = new ArrayList<>();
        try {
            ConnectivityManager cm = (ConnectivityManager)
                    getSystemService(CONNECTIVITY_SERVICE);
            for (Network n : cm.getAllNetworks()) {
                NetworkCapabilities c = cm.getNetworkCapabilities(n);
                if (c == null || c.hasTransport(
                        NetworkCapabilities.TRANSPORT_VPN)) continue;
                if (!c.hasCapability(
                        NetworkCapabilities.NET_CAPABILITY_INTERNET))
                    continue;
                if (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI))
                    wifi.add(n); else rest.add(n);
            }
        } catch (Throwable ignored) {}
        wifi.addAll(rest);
        return wifi;
    }

    private void updateUnderlying() {
        try {
            List<Network> list = underlyingNetworks();
            setUnderlyingNetworks(list.isEmpty() ? null
                    : list.toArray(new Network[0]));
        } catch (Throwable ignored) {}
    }

    /**
     * v1.24: direct sockets get protect() AND bindSocket() to the
     * preferred underlying network, exactly like proven net-bond.
     * protect() alone left the route choice to the system while
     * our own package sits inside the TUN; upload left but the
     * return path starved (v1.23: up 282 KB, down 8 KB).
     */
    private void bindDirect(Socket s) {
        try { protect(s); } catch (Throwable ignored) {}
        List<Network> list = underlyingNetworks();
        if (!list.isEmpty()) {
            try { list.get(0).bindSocket(s); } catch (Throwable ignored) {}
        }
    }

    private void bindDirect(DatagramSocket s) {
        try { protect(s); } catch (Throwable ignored) {}
        List<Network> list = underlyingNetworks();
        if (!list.isEmpty()) {
            try { list.get(0).bindSocket(s); } catch (Throwable ignored) {}
        }
    }

    private void establishTun(List<String> excluded) throws Exception {
        Builder b = new Builder();
        b.setSession("پروکسی‌لند");
        // v1.33 MTU SETTINGS: stored TUN MTU (default 1400 =
        // previous hardcoded value). Read at connect time, so
        // a change while connected applies after reconnect and
        // never drops the live tunnel.
        int mtu = TunLogic.sanitizeMtu(getSharedPreferences(
                "proxyapp", MODE_PRIVATE).getInt("tun_mtu",
                TunLogic.MTU_DEFAULT));
        activeMtu = mtu;
        b.setMtu(mtu);
        b.addAddress("10.8.0.2", 24);
        b.addRoute("0.0.0.0", 0);
        // v1.24: TUN exactly like proven net-bond v1.18 (88 MB
        // download on this phone): IPv4 only, NO IPv6 address/
        // route/DNS. Capturing ::/0 + RST-ing every IPv6 TCP flow
        // (v1.19-v1.23) left apps in happy-eyeballs stalls and
        // flooded DNS (190 queries/66 answers, download 8 KB in
        // the v1.23 report) while upload worked. IPv6 now bypasses
        // the TUN like net-bond; IPv4 carries the tunnel traffic.
        b.addDnsServer("8.8.8.8");
        b.addDnsServer("1.1.1.1");
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false);
        // Per-app split tunneling: excluded apps bypass the VPN.
        // Our own package stays IN so Xray's server dials hit the
        // direct-server rule in the forwarder.
        int excludedCount = 0;
        if (excluded != null) {
            for (String pkg : excluded) {
                if (pkg == null || pkg.equals(getPackageName())) continue;
                try {
                    b.addDisallowedApplication(pkg);
                    excludedCount++;
                } catch (Exception ignored) { }
            }
        }
        tun = b.establish();
        if (tun == null) throw new Exception("ساخت تونل VPN ناموفق بود");
        tunOut = new FileOutputStream(tun.getFileDescriptor());
        alive = true;
        updateUnderlying(); // v1.24: like net-bond setUnderlyingNetworks
        // Bounded pool (v1.5): an unbounded cached pool let a flood
        // of flows create thousands of threads and get the process
        // killed seconds after VPN start.
        // v1.20: core == max. With core 8 + a 128 queue the pool
        // never grew past 8 threads (executor only grows when the
        // queue is full), and each tcpConnect blocks for the flow's
        // life, so later flows queued forever.
        // v1.21: separate pools. One shared pool let long-lived
        // UDP/DNS flows starve TCP:
        // peak UDP 128 / TCP 96, DNS 40 queries / 4 answers.
        ThreadPoolExecutor tp = new ThreadPoolExecutor(
                TunLogic.FLOW_POOL_THREADS, TunLogic.FLOW_POOL_THREADS,
                60, TimeUnit.SECONDS, new LinkedBlockingQueue<>(128));
        tp.allowCoreThreadTimeOut(true);
        pool = tp;
        ThreadPoolExecutor up = new ThreadPoolExecutor(
                TunLogic.UDP_POOL_THREADS, TunLogic.UDP_POOL_THREADS,
                60, TimeUnit.SECONDS, new LinkedBlockingQueue<>(128));
        up.allowCoreThreadTimeOut(true);
        udpPool = up;
        ThreadPoolExecutor dp = new ThreadPoolExecutor(
                TunLogic.DNS_POOL_THREADS, TunLogic.DNS_POOL_THREADS,
                60, TimeUnit.SECONDS, new LinkedBlockingQueue<>(256));
        dp.allowCoreThreadTimeOut(true);
        dnsPool = dp;
        Thread reader = new Thread(this::tunLoop, "tun-reader");
        reader.setDaemon(true);
        reader.start();
        Thread janitor = new Thread(this::janitorLoop, "janitor");
        janitor.setDaemon(true);
        janitor.start();
        engineDiag += " | برنامه مستثنا: " + excludedCount;
    }

    /** startForeground with explicit specialUse type on API 29+
     *  (Android 14 targetSdk 34 requires the type; v1.4). */
    private void goForeground(boolean proxy) {
        if (Build.VERSION.SDK_INT >= 29) {
            // ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            startForeground(7, notification(proxy), 1073741824);
        } else {
            startForeground(7, notification(proxy));
        }
    }

    private Notification notification(boolean proxy) {
        NotificationManager nm = (NotificationManager)
                getSystemService(NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(new NotificationChannel(
                    "proxyland", "پروکسی‌لند",
                    NotificationManager.IMPORTANCE_LOW));
        }
        Intent open = new Intent(this, ProxyLandActivity.class);
        PendingIntent pi = PendingIntent.getActivity(this, 0, open,
                PendingIntent.FLAG_UPDATE_CURRENT
                        | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder nb = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, "proxyland")
                : new Notification.Builder(this);
        return nb.setContentTitle(proxy
                        ? "پروکسی‌لند — حالت پروکسی فعال است"
                        : "پروکسی‌لند — VPN فعال است")
                .setContentText(proxy
                        ? "SOCKS ‏127.0.0.1:10808 | HTTP ‏127.0.0.1:10809"
                        : "ترافیک از پروکسی انتخاب‌شده رد می‌شود")
                .setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setContentIntent(pi)
                .setOngoing(true)
                .build();
    }

    private synchronized void stopAll() {
        DftEngine.stopCover(); // v1.31: cover stops with connection
        alive = false;
        running = false;
        stopXray();
        for (TcpFlow f : tcpFlows.values()) f.closeQuietly();
        for (UdpFlow f : udpFlows.values()) f.closeQuietly();
        tcpFlows.clear(); udpFlows.clear();
        try { if (tun != null) tun.close(); } catch (Throwable ignored) {}
        tun = null; tunOut = null;
        if (pool != null) pool.shutdownNow();
        if (udpPool != null) udpPool.shutdownNow();
        if (dnsPool != null) dnsPool.shutdownNow();
        try { stopForeground(true); } catch (Throwable ignored) {}
        try { if (wakeLock != null && wakeLock.isHeld()) wakeLock.release(); }
        catch (Throwable ignored) {}
        wakeLock = null;
    }

    // ---------------- TUN packet loop ----------------

    private void tunLoop() {
        byte[] buf = new byte[32767];
        try (FileInputStream in = new FileInputStream(tun.getFileDescriptor())) {
            while (alive) {
                int n = in.read(buf);
                if (n <= 0) { if (!alive) break; continue; }
                try { handlePacket(buf, n); }
                catch (Throwable t) { Log.w(TAG, "packet", t); }
            }
        } catch (Throwable t) {
            if (alive) {
                lastError = "tun: " + t;
                Log.e(TAG, "tunLoop", t);
                stage("tun-reader-died");
                App.recordCrash(this, Thread.currentThread(), t);
                if (listener != null) listener.onFailed(lastError);
                stopAll();
                stopSelf();
            }
        }
    }

    private void handlePacket(byte[] p, int len) {
        if (len < 20) return;
        int version = (p[0] >> 4) & 0xF;
        if (version == 6) {
            if (len < 40) return;
            int payload = ((p[4] & 0xFF) << 8) | (p[5] & 0xFF);
            int total = Math.min(len, 40 + payload);
            int proto = p[6] & 0xFF;
            int off = 40;
            // Skip simple extension headers.
            while ((proto == 0 || proto == 43 || proto == 60)
                    && off + 2 <= total) {
                int next = p[off] & 0xFF;
                int extLen = ((p[off + 1] & 0xFF) + 1) * 8;
                off += extLen;
                proto = next;
                if (off > total) return;
            }
            byte[] src = java.util.Arrays.copyOfRange(p, 8, 24);
            byte[] dst = java.util.Arrays.copyOfRange(p, 24, 40);
            if (proto == 6) handleTcp(p, off, total, src, dst);
            else if (proto == 17) handleUdp(p, off, total, src, dst);
            return;
        }
        if (version != 4) return;
        int ihl = (p[0] & 0xF) * 4;
        if (ihl < 20 || len < ihl) return;
        int total = ((p[2] & 0xFF) << 8) | (p[3] & 0xFF);
        if (total > len) total = len;
        int proto = p[9] & 0xFF;
        byte[] src = {p[12], p[13], p[14], p[15]};
        byte[] dst = {p[16], p[17], p[18], p[19]};
        if (proto == 6) handleTcp(p, ihl, total, src, dst);
        else if (proto == 17) handleUdp(p, ihl, total, src, dst);
        // ICMP etc. dropped (ping through tunnel unsupported, noted in UI)
    }

    private void writeTun(byte[] pkt) {
        synchronized (tunLock) {
            if (tunOut == null) return;
            try { tunOut.write(pkt); } catch (IOException ignored) {}
        }
    }

    private byte[] buildPacket(byte[] src, byte[] dst, int proto, byte[] payload) {
        if (src.length == 16) {
            byte[] p = new byte[40 + payload.length];
            p[0] = 0x60;
            p[4] = (byte) (payload.length >> 8);
            p[5] = (byte) payload.length;
            p[6] = (byte) proto;
            p[7] = 64; // hop limit
            System.arraycopy(src, 0, p, 8, 16);
            System.arraycopy(dst, 0, p, 24, 16);
            System.arraycopy(payload, 0, p, 40, payload.length);
            return p;
        }
        int total = 20 + payload.length;
        byte[] p = new byte[total];
        p[0] = 0x45;
        p[2] = (byte) (total >> 8); p[3] = (byte) total;
        p[6] = 0x40; // DF
        p[8] = 64;   // TTL
        p[9] = (byte) proto;
        System.arraycopy(src, 0, p, 12, 4);
        System.arraycopy(dst, 0, p, 16, 4);
        int cs = TunLogic.checksum(p, 0, 20);
        p[10] = (byte) (cs >> 8); p[11] = (byte) cs;
        System.arraycopy(payload, 0, p, 20, payload.length);
        return p;
    }

    private class UdpFlow {
        final String key; final byte[] srcIp, dstIp;
        final int srcPort, dstPort, link, kind;
        byte[] actualIp; int actualPort;
        InetAddress relayAddr; int relayPort;
        Socket control;
        DatagramSocket socket;
        volatile long lastUse = System.currentTimeMillis();
        final java.util.List<byte[]> pending = new ArrayList<>();
        UdpFlow(String k, byte[] s, int sp, byte[] d, int dp,
                int link, int kind) {
            key = k; srcIp = s; srcPort = sp; dstIp = d; dstPort = dp;
            this.link = link; this.kind = kind;
            actualIp = d; actualPort = dp;
        }
        void closeQuietly() {
            try { if (socket != null) socket.close(); }
            catch (Throwable ignored) {}
            try { if (control != null) control.close(); }
            catch (Throwable ignored) {}
        }
    }

    private boolean isServerDst(byte[] dst, int port) {
        return port == srvPort && srvIps.contains(ipStr(dst));
    }

    private static boolean isPrivateDst(byte[] d) {
        if (d.length == 16) {
            int a = d[0] & 0xFF, b = d[1] & 0xFF;
            boolean loopback = true;
            for (int i = 0; i < 15; i++) if (d[i] != 0) loopback = false;
            return loopback || (a == 0xFE && (b & 0xC0) == 0x80)
                    || (a & 0xFE) == 0xFC; // link-local / ULA
        }
        int a = d[0] & 0xFF, b = d[1] & 0xFF;
        return a == 10 || a == 127 || (a == 172 && b >= 16 && b <= 31)
                || (a == 192 && b == 168) || (a == 169 && b == 254);
    }

    /** One underlying-network resolver + the network to bind to. */
    private static class DnsTarget {
        final byte[] ip; final Network net;
        DnsTarget(byte[] ip, Network net) { this.ip = ip; this.net = net; }
    }

    private volatile List<DnsTarget> dnsCache;
    // v1.24: answer cache (qname+qtype -> response, 60 s). The
    // modem resolver was flooded with repeats (190 queries in
    // v1.23); cached answers never touch it again.
    private static final Map<String, Object[]> dnsCacheMap =
            new ConcurrentHashMap<>();
    private volatile long dnsCacheAt;

    /**
     * v1.19/v1.21: DNS of the UNDERLYING networks, never the VPN
     * itself. getActiveNetwork() returns our own VPN, whose DNS
     * servers are the 8.8.8.8/1.1.1.1 we advertised in the TUN
     * builder; external DNS is blocked on the user's network
     * (proven in net-bond v1.7). v1.21 collects EVERY IPv4
     * resolver (Wi-Fi first, then cellular) instead of only the
     * first: the modem resolver alone answered only 4 of 40
     * queries in the v1.20 report, so a query now retries the
     * next resolver and then a second round before giving up.
     * Cached 10 s so a query burst does not rescan networks.
     */
    private List<DnsTarget> dnsTargets() {
        List<DnsTarget> cached = dnsCache;
        if (cached != null && !cached.isEmpty()
                && System.currentTimeMillis() - dnsCacheAt < 10000) {
            return cached;
        }
        List<DnsTarget> wifi = new ArrayList<>();
        List<DnsTarget> cell = new ArrayList<>();
        List<DnsTarget> other = new ArrayList<>();
        try {
            ConnectivityManager cm = (ConnectivityManager)
                    getSystemService(CONNECTIVITY_SERVICE);
            for (Network n : cm.getAllNetworks()) {
                NetworkCapabilities c = cm.getNetworkCapabilities(n);
                if (c == null || c.hasTransport(
                        NetworkCapabilities.TRANSPORT_VPN)) continue;
                if (!c.hasCapability(
                        NetworkCapabilities.NET_CAPABILITY_INTERNET))
                    continue;
                LinkProperties lp = cm.getLinkProperties(n);
                if (lp == null) continue;
                List<DnsTarget> bucket = c.hasTransport(
                        NetworkCapabilities.TRANSPORT_WIFI) ? wifi
                        : c.hasTransport(NetworkCapabilities
                                .TRANSPORT_CELLULAR) ? cell : other;
                for (InetAddress a : lp.getDnsServers()) {
                    if (a.getAddress().length != 4) continue;
                    boolean dup = false;
                    for (DnsTarget t : bucket)
                        if (java.util.Arrays.equals(t.ip, a.getAddress()))
                            dup = true;
                    if (!dup) bucket.add(new DnsTarget(a.getAddress(), n));
                }
            }
        } catch (Throwable ignored) {}
        List<DnsTarget> all = new ArrayList<>();
        all.addAll(wifi); all.addAll(cell); all.addAll(other);
        if (!all.isEmpty()) {
            dnsCache = all;
            dnsCacheAt = System.currentTimeMillis();
            StringBuilder b = new StringBuilder();
            for (DnsTarget t : all) {
                if (b.length() > 0) b.append(", ");
                b.append(ipStr(t.ip));
            }
            dnsUsed = b.toString();
        }
        return all;
    }

    /**
     * v1.21: one-shot DNS. Early builds let the core answer DNS;
     * the hand forwarder held each query as a 60 s UDP flow in
     * the shared pool, so queries queued/dropped at the flow cap
     * (DNS 40/4, ping OK, no output). Now: dedicated DNS pool,
     * fresh socket per attempt, short timeout, every underlying
     * resolver tried, second round, reply spoofed from the
     * address the app queried. No flow, no cap, no starvation.
     */
    private void handleDnsQuery(byte[] src, int srcPort,
                                byte[] dst, int dstPort, byte[] data) {
        String cacheKey = TunLogic.dnsCacheKey(data);
        if (cacheKey != null) {
            Object[] hit = dnsCacheMap.get(cacheKey);
            if (hit != null && System.currentTimeMillis()
                    - (Long) hit[1] < 60000) {
                byte[] resp = TunLogic.dnsWithId((byte[]) hit[0], data);
                if (resp != null) {
                    byte[] seg = new byte[8 + resp.length];
                    put16(seg, 0, dstPort); put16(seg, 2, srcPort);
                    put16(seg, 4, 8 + resp.length);
                    System.arraycopy(resp, 0, seg, 8, resp.length);
                    put16(seg, 6, TunLogic.transportChecksum(
                            dst, src, 17, seg, 0, seg.length));
                    writeTun(buildPacket(dst, src, 17, seg));
                    dnsAnswers.incrementAndGet();
                    totalDown.addAndGet(resp.length);
                    return;
                }
            }
        }
        List<DnsTarget> targets = dnsTargets();
        if (targets.isEmpty()) {
            targets = new ArrayList<>();
            targets.add(new DnsTarget(new byte[]{8, 8, 8, 8}, null));
            dnsUsed = "8.8.8.8 (fallback)";
        }
        totalUp.addAndGet(data.length);
        for (int round = 0; round < TunLogic.DNS_ROUNDS; round++) {
            for (DnsTarget t : targets) {
                if (!alive) return;
                DatagramSocket s = null;
                try {
                    s = new DatagramSocket();
                    protect(s);
                    if (t.net != null) {
                        try { t.net.bindSocket(s); }
                        catch (Throwable ignored) {}
                    }
                    s.setSoTimeout(TunLogic.DNS_TIMEOUT_MS);
                    s.send(new DatagramPacket(data, data.length,
                            InetAddress.getByAddress(t.ip), 53));
                    byte[] buf = new byte[4096];
                    DatagramPacket dp = new DatagramPacket(buf, buf.length);
                    s.receive(dp);
                    int n = dp.getLength();
                    // Must be a DNS reply to THIS query (same ID).
                    if (n < 12 || data.length < 2
                            || buf[0] != data[0] || buf[1] != data[1]) {
                        continue;
                    }
                    byte[] seg = new byte[8 + n];
                    put16(seg, 0, dstPort); put16(seg, 2, srcPort);
                    put16(seg, 4, 8 + n);
                    System.arraycopy(buf, 0, seg, 8, n);
                    int cs = TunLogic.transportChecksum(
                            dst, src, 17, seg, 0, seg.length);
                    put16(seg, 6, cs);
                    writeTun(buildPacket(dst, src, 17, seg));
                    dnsAnswers.incrementAndGet();
                    totalDown.addAndGet(n);
                    if (cacheKey != null && dnsCacheMap.size() < 512) {
                        byte[] copy = new byte[n];
                        System.arraycopy(buf, 0, copy, 0, n);
                        dnsCacheMap.put(cacheKey, new Object[]{copy,
                                System.currentTimeMillis()});
                    }
                    return;
                } catch (Throwable ignored) {
                    // timeout / unreachable: try next resolver
                } finally {
                    if (s != null) try { s.close(); } catch (Throwable ignored) {}
                }
            }
        }
    }

    private void handleUdp(byte[] p, int off, int total, byte[] src, byte[] dst) {
        if (total < off + 8) return;
        int srcPort = u16(p, off), dstPort = u16(p, off + 2);
        int dataLen = total - off - 8;
        String key = ipStr(src) + ":" + srcPort + ">" + ipStr(dst) + ":" + dstPort;
        if (dstPort == 443) return; // QUIC: apps fall back to TCP (all modes, v1.5)
        if (dstPort == 53) {
            // v1.21: one-shot DNS, never a 60 s flow (DNS 40/4).
            dnsQueries.incrementAndGet();
            byte[] data = new byte[dataLen];
            System.arraycopy(p, off + 8, data, 0, dataLen);
            final byte[] fSrc = src.clone(), fDst = dst.clone();
            try {
                if (dnsPool != null) dnsPool.execute(() ->
                        handleDnsQuery(fSrc, srcPort, fDst, dstPort, data));
            } catch (RejectedExecutionException ignored) {}
            return;
        }
        UdpFlow f = udpFlows.get(key);
        if (f == null && udpFlows.size() >= 128) {
            // v1.21: evict the oldest idle UDP flow instead of
            // silently dropping the new one at the cap.
            UdpFlow oldest = null;
            for (UdpFlow o : udpFlows.values())
                if (oldest == null || o.lastUse < oldest.lastUse)
                    oldest = o;
            if (oldest != null) {
                udpFlows.remove(oldest.key);
                oldest.closeQuietly();
            }
        }
        if (f == null) {
            int kind;
            if (isServerDst(dst, dstPort) || isPrivateDst(dst)) {
                kind = KIND_DIRECT;
            } else {
                kind = KIND_SOCKS_UDP;
            }
            f = new UdpFlow(key, src.clone(), srcPort, dst.clone(),
                    dstPort, 0, kind);
            if (kind != KIND_SOCKS_UDP) {
                // Create the socket inline (cheap) so the TUN reader
                // never blocks waiting for a worker thread (v1.5).
                try {
                    DatagramSocket s = new DatagramSocket();
                    bindDirect(s);
                    s.setSoTimeout(TunLogic.UDP_FLOW_TIMEOUT_MS);
                    f.socket = s;
                } catch (Throwable t) { return; }
            }
            udpFlows.put(key, f);
            peakUdp = Math.max(peakUdp, udpFlows.size());
            final UdpFlow flow = f;
            try {
                if (udpPool != null) udpPool.execute(() -> udpRun(flow));
            } catch (RejectedExecutionException e) {
                udpFlows.remove(key);
                f.closeQuietly();
                return;
            }
        }
        f.lastUse = System.currentTimeMillis();
        if (f.socket == null) {
            // SOCKS UDP associate still pending: queue bounded.
            synchronized (f.pending) {
                if (f.pending.size() < 32) {
                    byte[] data = new byte[dataLen];
                    System.arraycopy(p, off + 8, data, 0, dataLen);
                    f.pending.add(data);
                }
            }
            return;
        }
        try {
            byte[] data = new byte[dataLen];
            System.arraycopy(p, off + 8, data, 0, dataLen);
            if (f.kind == KIND_SOCKS_UDP) {
                if (f.relayAddr == null) return;
                byte[] pkt = socksUdpPacket(dst, dstPort, data);
                f.socket.send(new DatagramPacket(pkt, pkt.length,
                        f.relayAddr, f.relayPort));
                totalUp.addAndGet(dataLen);
            } else {
                f.socket.send(new DatagramPacket(data, dataLen,
                        InetAddress.getByAddress(f.actualIp), f.actualPort));
                totalUp.addAndGet(dataLen);
            }
        } catch (Throwable ignored) {}
    }

    private static byte[] socksUdpPacket(byte[] dst, int dstPort,
                                         byte[] data) {
        int hdr = 4 + dst.length + 2;
        byte[] pkt = new byte[hdr + data.length];
        pkt[3] = (byte) (dst.length == 16 ? 4 : 1);
        System.arraycopy(dst, 0, pkt, 4, dst.length);
        put16(pkt, 4 + dst.length, dstPort);
        System.arraycopy(data, 0, pkt, hdr, data.length);
        return pkt;
    }

    private void udpRun(UdpFlow f) {
        try {
            DatagramSocket s = f.socket != null ? f.socket
                    : new DatagramSocket();
            if (f.kind == KIND_SOCKS_UDP) {
                // SOCKS5 UDP ASSOCIATE against Xray's inbound.
                Socket ctl = new Socket();
                ctl.setSoTimeout(10000);
                ctl.connect(new InetSocketAddress("127.0.0.1", socksPort), 5000);
                OutputStream co = ctl.getOutputStream();
                InputStream ci = ctl.getInputStream();
                co.write(new byte[]{5, 1, 0}); co.flush();
                byte[] g = readN(ci, 2);
                if (g[0] != 5 || g[1] != 0) throw new IOException("socks greeting");
                co.write(new byte[]{5, 3, 0, 1, 0, 0, 0, 0, 0, 0});
                co.flush();
                byte[] h = readN(ci, 4);
                if (h[1] != 0) throw new IOException("udp associate " + h[1]);
                byte[] addr;
                if (h[3] == 1) addr = readN(ci, 4);
                else if (h[3] == 4) addr = readN(ci, 16);
                else if (h[3] == 3) addr = readN(ci, readN(ci, 1)[0] & 0xFF);
                else throw new IOException("socks atyp");
                byte[] pb = readN(ci, 2);
                f.relayPort = u16(pb, 0);
                f.relayAddr = (h[3] == 3)
                        ? InetAddress.getByName(new String(addr,
                                java.nio.charset.StandardCharsets.US_ASCII))
                        : InetAddress.getByAddress(addr);
                if (f.relayAddr.isAnyLocalAddress())
                    f.relayAddr = InetAddress.getByName("127.0.0.1");
                f.control = ctl;
            } else {
                bindDirect(s);
            }
            s.setSoTimeout(TunLogic.UDP_FLOW_TIMEOUT_MS);
            f.socket = s;
            if (f.kind == KIND_SOCKS_UDP && f.relayAddr != null) {
                synchronized (f.pending) {
                    for (byte[] data : f.pending) {
                        byte[] pkt = socksUdpPacket(f.dstIp, f.dstPort, data);
                        try {
                            s.send(new DatagramPacket(pkt, pkt.length,
                                    f.relayAddr, f.relayPort));
                        } catch (Throwable ignored) {}
                    }
                    f.pending.clear();
                }
            }
            byte[] buf = new byte[32767];
            while (alive && !s.isClosed()) {
                DatagramPacket dp = new DatagramPacket(buf, buf.length);
                try { s.receive(dp); } catch (IOException e) { break; }
                if (f.kind == KIND_DNS) dnsAnswers.incrementAndGet();
                f.lastUse = System.currentTimeMillis();
                int n = dp.getLength();
                int off = dp.getOffset();
                if (f.kind == KIND_SOCKS_UDP) {
                    // strip SOCKS UDP header (RSV2 FRAG1 ATYP1 ...)
                    if (n < 10) continue;
                    int hdr = dp.getData()[off + 3] == 4 ? 22
                            : dp.getData()[off + 3] == 3
                                ? 7 + (dp.getData()[off + 4] & 0xFF) : 10;
                    if (n <= hdr) continue;
                    off += hdr; n -= hdr;
                }
                byte[] seg = new byte[8 + n];
                put16(seg, 0, f.dstPort); put16(seg, 2, f.srcPort);
                put16(seg, 4, 8 + n);
                System.arraycopy(dp.getData(), off, seg, 8, n);
                int cs = TunLogic.transportChecksum(f.dstIp, f.srcIp, 17, seg, 0, seg.length);
                put16(seg, 6, cs);
                writeTun(buildPacket(f.dstIp, f.srcIp, 17, seg));
                totalDown.addAndGet(n);
                if (f.kind == KIND_SOCKS_UDP) socksDown.addAndGet(n);
                else directDown.addAndGet(n);
            }
        } catch (Throwable ignored) {
        } finally {
            udpFlows.remove(f.key);
            f.closeQuietly();
        }
    }

    // ---------------- TCP ----------------

    private class TcpFlow {
        final String key; final byte[] srcIp, dstIp; final int srcPort, dstPort, link, kind;
        Socket socket; OutputStream sockOut;
        volatile boolean connected, closed, finSent, clientFin;
        long clientSeq;        // next expected from client
        long serverSeq;        // next to send to client
        final long isn;        // initial server seq (SYN-ACK)
        long serverAcked;      // acked by client
        int clientWindow = 65535;
        final TreeMap<Long, byte[]> reorder = new TreeMap<>();
        // v1.24: unacked return segments for retransmission. The
        // forwarder sent each segment exactly once; one lost/
        // unacked segment stalled the flow at the window forever
        // (upload fine, download ~0). Janitor resends the oldest
        // unacked segment when ACK progress stops.
        final TreeMap<Long, byte[]> unackedSegs = new TreeMap<>();
        volatile long lastAckProgress = System.currentTimeMillis();
        volatile long lastUse = System.currentTimeMillis();
        TcpFlow(String k, byte[] s, int sp, byte[] d, int dp, int link, int kind) {
            key = k; srcIp = s; srcPort = sp; dstIp = d; dstPort = dp;
            this.link = link; this.kind = kind;
            serverSeq = (long) (Math.random() * 0x7FFFFFFFL);
            isn = serverSeq;
            serverAcked = serverSeq;
        }
        void closeQuietly() {
            closed = true;
            try { if (socket != null) socket.close(); } catch (Throwable ignored) {}
        }
    }

    private void handleTcp(byte[] p, int off, int total, byte[] src, byte[] dst) {
        if (total < off + 20) return;
        int srcPort = u16(p, off), dstPort = u16(p, off + 2);
        long seq = u32(p, off + 4), ack = u32(p, off + 8);
        int hdrLen = ((p[off + 12] >> 4) & 0xF) * 4;
        if (hdrLen < 20 || total < off + hdrLen) return;
        int flags = p[off + 13] & 0xFF;
        int window = u16(p, off + 14);
        int dataLen = total - off - hdrLen;
        String key = ipStr(src) + ":" + srcPort + ">" + ipStr(dst) + ":" + dstPort;

        boolean syn = (flags & 0x02) != 0, ackF = (flags & 0x10) != 0;
        boolean fin = (flags & 0x01) != 0, rst = (flags & 0x04) != 0;

        TcpFlow f = tcpFlows.get(key);
        if (syn && !ackF) {
            if (f != null) { // retransmitted SYN
                // SYN+ACK again with the ORIGINAL isn: resending it
                // with the advanced serverSeq made the client RST
                // the flow (v1.18).
                if (f.connected) sendTcpAt(f, 0x12, null, f.isn);
                return;
            }
            // v1.19/v1.22: Xray mode IPv4-only; RST IPv6 so apps
            // fall back to IPv4 at once instead of hanging on a
            // server with no IPv6 relay.
            if (TunLogic.rejectIpv6Tcp(dst.length)) {
                sendRst(src, srcPort, dst, dstPort, seq);
                return;
            }
            int kind;
            if (isServerDst(dst, dstPort) || isPrivateDst(dst)) {
                kind = KIND_DIRECT;
            } else {
                kind = KIND_SOCKS;
            }
            if (tcpFlows.size() >= 256) { // flow cap (v1.5)
                sendRst(src, srcPort, dst, dstPort, seq);
                return;
            }
            f = new TcpFlow(key, src.clone(), srcPort, dst.clone(),
                    dstPort, 0, kind);
            f.clientSeq = seq + 1;
            f.clientWindow = Math.max(window, 4096);
            tcpFlows.put(key, f);
            peakTcp = Math.max(peakTcp, tcpFlows.size());
            final TcpFlow flow = f;
            try {
                if (pool != null) pool.execute(() -> tcpConnect(flow));
            } catch (RejectedExecutionException e) {
                tcpFlows.remove(key);
                sendRst(src, srcPort, dst, dstPort, seq);
            }
            return;
        }
        if (f == null) {
            if (!rst) sendRst(src, srcPort, dst, dstPort, seq);
            return;
        }
        f.lastUse = System.currentTimeMillis();
        synchronized (f) {
            f.clientWindow = Math.max(window, 4096);
            if (ackF && TunLogic.seqBefore(f.serverAcked, ack)) {
                f.serverAcked = ack;
                f.lastAckProgress = System.currentTimeMillis();
                while (!f.unackedSegs.isEmpty()) {
                    Map.Entry<Long, byte[]> e =
                            f.unackedSegs.firstEntry();
                    if (TunLogic.seqBefore(ack, e.getKey()
                            + e.getValue().length)) break;
                    f.unackedSegs.pollFirstEntry();
                }
            }
            if (rst) { tcpFlows.remove(key); f.closeQuietly(); return; }
            if (dataLen > 0) {
                byte[] data = new byte[dataLen];
                System.arraycopy(p, off + hdrLen, data, 0, dataLen);
                if (!TunLogic.seqBefore(seq, f.clientSeq)) {
                    f.reorder.put(seq, data);
                } else if (TunLogic.seqBefore(f.clientSeq, seq + dataLen)) {
                    // partial overlap: keep the new tail
                    int skip = (int) (f.clientSeq - seq);
                    byte[] tail = new byte[dataLen - skip];
                    System.arraycopy(data, skip, tail, 0, tail.length);
                    f.reorder.put(f.clientSeq, tail);
                }
                drainToSocket(f);
                sendTcp(f, 0x10, null); // ACK
            }
            if (fin) {
                if (seq + dataLen == f.clientSeq || dataLen == 0) {
                    f.clientSeq = Math.max(f.clientSeq, seq + dataLen + 1);
                    f.clientFin = true;
                    sendTcp(f, 0x10, null);
                    try { if (f.socket != null) f.socket.shutdownOutput(); } catch (Throwable ignored) {}
                    if (f.finSent) { tcpFlows.remove(key); f.closeQuietly(); }
                }
            }
            if (f.finSent && ackF && !TunLogic.seqBefore(ack, f.serverSeq)) {
                tcpFlows.remove(key);
                f.closeQuietly();
            }
        }
    }

    private void drainToSocket(TcpFlow f) {
        while (true) {
            byte[] data = f.reorder.remove(f.clientSeq);
            if (data == null) return;
            f.clientSeq += data.length;
            if (f.sockOut != null) {
                try {
                    f.sockOut.write(data);
                    f.sockOut.flush();
                    totalUp.addAndGet(data.length);
                    if (f.kind == KIND_SOCKS)
                        socksUp.addAndGet(data.length);
                    else directUp.addAndGet(data.length);
                } catch (IOException e) {
                    f.closeQuietly();
                    return;
                }
            }
            // if not connected yet, data is held by seq accounting only;
            // tcpConnect flushes reorder buffer after connect via pending list
            else {
                f.reorder.put(f.clientSeq - data.length, data);
                f.clientSeq -= data.length;
                return;
            }
        }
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

    /** SOCKS5 CONNECT to Xray's local inbound for this flow. */
    private Socket socksConnect(TcpFlow f) throws IOException {
        Socket s = new Socket();
        s.setTcpNoDelay(true);
        s.setSoTimeout(15000);
        s.connect(new InetSocketAddress("127.0.0.1", socksPort), 5000);
        OutputStream out = s.getOutputStream();
        InputStream in = s.getInputStream();
        out.write(new byte[]{5, 1, 0}); out.flush();
        byte[] g = readN(in, 2);
        if (g[0] != 5 || g[1] != 0) throw new IOException("socks greeting");
        byte[] req = new byte[4 + f.dstIp.length + 2];
        req[0] = 5; req[1] = 1;
        req[3] = (byte) (f.dstIp.length == 16 ? 4 : 1);
        System.arraycopy(f.dstIp, 0, req, 4, f.dstIp.length);
        put16(req, 4 + f.dstIp.length, f.dstPort);
        out.write(req); out.flush();
        byte[] h = readN(in, 4);
        if (h[1] != 0) throw new IOException("socks connect " + h[1]);
        if (h[3] == 1) readN(in, 4);
        else if (h[3] == 4) readN(in, 16);
        else if (h[3] == 3) readN(in, readN(in, 1)[0] & 0xFF);
        readN(in, 2);
        s.setSoTimeout(0);
        return s;
    }

    private void tcpConnect(TcpFlow f) {
        try {
            Socket s;
            if (f.kind == KIND_SOCKS) {
                socksTcpAttempt.incrementAndGet();
                s = socksConnect(f);
                socksTcpOk.incrementAndGet();
            } else {
                s = new Socket();
                bindDirect(s);
                s.setTcpNoDelay(true);
                s.connect(new InetSocketAddress(
                        InetAddress.getByAddress(f.dstIp), f.dstPort), 15000);
            }
            f.socket = s;
            f.sockOut = s.getOutputStream();
            synchronized (f) {
                f.connected = true;
                sendTcp(f, 0x12, null); // SYN+ACK
                f.serverSeq += 1;
                f.serverAcked = f.serverSeq;
                drainToSocket(f);
            }
            InputStream in = s.getInputStream();
            byte[] buf = new byte[1200];
            while (alive && !f.closed) {
                // respect client window
                long unacked;
                synchronized (f) { unacked = f.serverSeq - f.serverAcked; }
                if (unacked > Math.max(f.clientWindow - 1200, 1200)) { sleep(20); continue; }
                int n = in.read(buf);
                if (n < 0) break;
                byte[] data = new byte[n];
                System.arraycopy(buf, 0, data, 0, n);
                synchronized (f) {
                    f.unackedSegs.put(f.serverSeq, data);
                    sendTcp(f, 0x18, data); // PSH+ACK
                    f.serverSeq += n;
                    f.lastAckProgress = System.currentTimeMillis();
                }
                totalDown.addAndGet(n);
                if (f.kind == KIND_SOCKS) socksDown.addAndGet(n);
                else directDown.addAndGet(n);
                f.lastUse = System.currentTimeMillis();
            }
            synchronized (f) {
                if (!f.closed) {
                    sendTcp(f, 0x11, null); // FIN+ACK
                    f.serverSeq += 1;
                    f.finSent = true;
                    if (f.clientFin) { tcpFlows.remove(f.key); f.closeQuietly(); }
                }
            }
        } catch (Throwable t) {
            if (f.kind == KIND_SOCKS && !f.connected) {
                socksTcpFail.incrementAndGet();
                lastSocksError = String.valueOf(t.getMessage() == null
                        ? t : t.getMessage());
            }
            synchronized (f) {
                if (!f.connected) sendRst(f.srcIp, f.srcPort, f.dstIp, f.dstPort, f.clientSeq - 1);
                tcpFlows.remove(f.key);
                f.closeQuietly();
            }
        }
    }

    /** Caller holds flow lock (or flow not yet shared). seq = serverSeq, ack = clientSeq. */
    private void sendTcp(TcpFlow f, int flags, byte[] data) {
        sendTcpAt(f, flags, data, f.serverSeq);
    }

    private void sendTcpAt(TcpFlow f, int flags, byte[] data, long seq) {
        int len = data == null ? 0 : data.length;
        byte[] seg = new byte[20 + len];
        put16(seg, 0, f.dstPort); put16(seg, 2, f.srcPort);
        put32(seg, 4, seq);
        put32(seg, 8, f.clientSeq);
        seg[12] = 0x50;
        seg[13] = (byte) flags;
        put16(seg, 14, 65535);
        if (len > 0) System.arraycopy(data, 0, seg, 20, len);
        int cs = TunLogic.transportChecksum(f.dstIp, f.srcIp, 6, seg, 0, seg.length);
        put16(seg, 16, cs);
        writeTun(buildPacket(f.dstIp, f.srcIp, 6, seg));
    }

    private void sendRst(byte[] src, int srcPort, byte[] dst, int dstPort, long seq) {
        byte[] seg = new byte[20];
        put16(seg, 0, dstPort); put16(seg, 2, srcPort);
        put32(seg, 4, 0);
        put32(seg, 8, seq + 1);
        seg[12] = 0x50;
        seg[13] = 0x14; // RST+ACK
        int cs = TunLogic.transportChecksum(dst, src, 6, seg, 0, seg.length);
        put16(seg, 16, cs);
        writeTun(buildPacket(dst, src, 6, seg));
    }

    private void janitorLoop() {
        while (alive) {
            sleep(500);
            // v1.24: retransmit oldest unacked return segment per
            // flow when ACK progress has stopped for >900 ms.
            long rnow = System.currentTimeMillis();
            for (TcpFlow f : tcpFlows.values()) {
                if (!f.connected || f.closed) continue;
                synchronized (f) {
                    if (f.unackedSegs.isEmpty()) continue;
                    if (rnow - f.lastAckProgress < 900) continue;
                    Map.Entry<Long, byte[]> e =
                            f.unackedSegs.firstEntry();
                    sendTcpAt(f, 0x18, e.getValue(), e.getKey());
                    retransmits.incrementAndGet();
                    f.lastAckProgress = rnow; // back off next round
                }
            }
            long now = System.currentTimeMillis();
            for (Map.Entry<String, UdpFlow> e : udpFlows.entrySet())
                if (now - e.getValue().lastUse > TunLogic.UDP_FLOW_TIMEOUT_MS) e.getValue().closeQuietly();
            for (Map.Entry<String, TcpFlow> e : tcpFlows.entrySet())
                if (now - e.getValue().lastUse > 300000) {
                    tcpFlows.remove(e.getKey());
                    e.getValue().closeQuietly();
                }
        }
    }

    // ---------------- helpers ----------------
    static int u16(byte[] b, int o) { return ((b[o] & 0xFF) << 8) | (b[o + 1] & 0xFF); }
    static long u32(byte[] b, int o) {
        return ((long) (b[o] & 0xFF) << 24) | ((b[o + 1] & 0xFF) << 16)
                | ((b[o + 2] & 0xFF) << 8) | (b[o + 3] & 0xFF);
    }
    static void put16(byte[] b, int o, int v) { b[o] = (byte) (v >> 8); b[o + 1] = (byte) v; }
    static void put32(byte[] b, int o, long v) {
        b[o] = (byte) (v >> 24); b[o + 1] = (byte) (v >> 16);
        b[o + 2] = (byte) (v >> 8); b[o + 3] = (byte) v;
    }
    static String ipStr(byte[] ip) {
        try {
            return InetAddress.getByAddress(ip).getHostAddress();
        } catch (Throwable e) {
            return (ip[0] & 0xFF) + "." + (ip[1] & 0xFF) + "."
                    + (ip[2] & 0xFF) + "." + (ip[3] & 0xFF);
        }
    }
    static void sleep(long ms) { try { Thread.sleep(ms); } catch (InterruptedException ignored) {} }
}
