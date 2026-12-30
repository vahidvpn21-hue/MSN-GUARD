package com.vahid.proxyapp;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.SeekBar;
import android.widget.Switch;
import android.content.res.ColorStateList;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.util.Map;

import libv2ray.Libv2ray;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ConcurrentHashMap;

/**
 * پروکسی‌لند v1.33 — page 1: simple tidy light list like the
 * reference screenshot (original design), servers with
 * test/connect; page 2: proxy section. Tidy config list
 * design), HTTP/HTTPS/SOCKS5/WireGuard +
 * VLESS/VMess/Trojan/Shadowsocks via Xray, VPN mode and local
 * proxy mode, per-app split tunneling (exclude selected apps),
 * ⋮ menu: restart service, delete all/duplicates/invalid,
 * clipboard export, find selected, sort by test, TCPing,
 * real-delay test, subscription update.
 */
public class ProxyLandActivity extends Activity {
    // Dark blue neon design (reference screenshot), real values only.
    static final int NAVY = Color.parseColor("#0A2A5E");
    static final int CREAM = Color.parseColor("#020B24");
    static final int AMBER = Color.parseColor("#00A3FF");
    static final int SAND = Color.parseColor("#0B2B5C");
    static final int INK = Color.WHITE;
    static final int MUTED = Color.parseColor("#9DB8E8");
    static final int GREEN = Color.parseColor("#2BFF6A");
    static final int RED = Color.parseColor("#FF4D6D");
    static final int CARD = Color.parseColor("#06204A");
    static final int NEON = Color.parseColor("#00E676");
    // Glass theme everywhere (v1.26): the v1.25 gear-menu glass
    // (translucent navy gradient, light border, bold white text)
    // applied to every section. Layout/logic unchanged.
    static final int L_BG = Color.parseColor("#0A1830");
    static final int L_INK = Color.WHITE;
    static final int L_MUTED = Color.parseColor("#B9CBEA");
    static final int L_LINE = Color.argb(70, 255, 255, 255);
    static final int L_SEL = Color.argb(90, 0, 163, 255);
    static final int L_ORANGE = Color.parseColor("#FF8F00");
    static final int L_GREEN = Color.parseColor("#2BFF6A");
    static final int L_PILL = Color.argb(52, 255, 255, 255);
    static final int L_ACCENT = Color.parseColor("#4FC3FF");

    private final List<ProxyItem> items = new ArrayList<>();
    private int selected = -1;
    private String filter = "all"; // all | alive | fav
    private String search = "";
    private boolean settingsTab = false;
    private boolean apnTab = false; // page 2: proxy
    private boolean dftTab = false; // v1.31: DFT section
    private final Set<String> collapsedSections = new HashSet<>();
    private boolean proxyMode = false; // false=VPN, true=local proxy
    private boolean searchVisible = false;

    private LinearLayout root, listBox, contentBox;
    private ScrollView mainScroll;
    private TextView statusTitle, statusSub, trafficText, countText;
    private Button connectBtn;
    // v1.28: real-ping corner chip state. Kept in fields so the
    // 1s status refresh / list rebuild never clears the result.
    private Button realPingBtn;
    private volatile boolean realPingBusy = false;
    private volatile String realPingLabel = "🌐 پینگ واقعی";
    private final ExecutorService realPingPool =
            Executors.newSingleThreadExecutor(r -> {
                Thread t = new Thread(r, "real-ping");
                t.setDaemon(true);
                return t;
            });
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService pool = Executors.newFixedThreadPool(8);
    // v1.30: dedicated 16-thread pool for per-server real ping.
    // Was the shared 8-thread pool (also used by subscription /
    // speed tasks), so 100+ configs queued behind other work.
    private final ExecutorService pingPool =
            Executors.newFixedThreadPool(16, r -> {
                Thread t = new Thread(r, "server-ping");
                t.setDaemon(true);
                return t;
            });
    // v1.30: host -> IPv4 cache; subscriptions repeat hosts and
    // DNS was re-resolved for every single config.
    private final ConcurrentHashMap<String, String> pingDnsCache =
            new ConcurrentHashMap<>();
    private volatile boolean xrayEnvReady = false;
    private Typeface bold, medium, regular;
    // v1.31 DFT page state (working copy; persisted on save,
    // auto-applied on change while DFT is active).
    private DftLogic.Settings dftWork;
    private volatile boolean dftTestBusy = false;
    // v1.33: real UDP DNS ping per provider (-1 = untested/failed)
    private final java.util.Map<String, Long> dftPings =
            new java.util.concurrent.ConcurrentHashMap<>();
    private TextView dftStatusTitle, dftChipTarget, dftChipDns,
            dftChipPing, dftResultText, dftCounterText, dftPillText;
    private LinearLayout dftDnsList;
    private final java.util.Map<String, LinearLayout> dftDnsRows =
            new java.util.HashMap<>();
    private final java.util.Map<String, TextView> dftDnsPingTexts =
            new java.util.HashMap<>();
    private String dftDnsOrderSig = "";
    private Button dftSaveBtn, dftTestBtn;
    private boolean dftCoverShown = false;

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        bold = Typeface.createFromAsset(getAssets(), "fonts/vazirmatn_bold.ttf");
        medium = Typeface.createFromAsset(getAssets(), "fonts/vazirmatn_medium.ttf");
        regular = Typeface.createFromAsset(getAssets(), "fonts/vazirmatn_regular.ttf");
        loadItems();
        collapsedSections.addAll(prefs().getStringSet(
                "collapsed_sections", new HashSet<>()));
        proxyMode = prefs().getBoolean("proxy_mode", false);
        buildUi();
        ProxyVpnService.listener = new ProxyVpnService.Listener() {
            @Override public void onStarted() { ui.post(() -> refresh()); }
            @Override public void onFailed(String m) {
                ui.post(() -> { toast(m); refresh(); });
            }
            @Override public void onStopped() { ui.post(() -> refresh()); }
        };
        ui.postDelayed(this::tick, 1000);
        // Ask once at launch. Requesting it inside startEngine (v1.3)
        // raced the foreground-service start and could crash/kill it.
        try {
            if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(
                    "android.permission.POST_NOTIFICATIONS")
                    != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{
                        "android.permission.POST_NOTIFICATIONS"}, 7);
            }
        } catch (Throwable ignored) {}
        showCrashIfAny();
    }

    /** Visible crash report (v1.4): dialog on next launch. */
    private void showCrashIfAny() {
        try {
            if (!prefs().getBoolean("crash_unseen", false)) return;
            String crash = prefs().getString("last_crash", "");
            if (crash.isEmpty()) {
                try {
                    java.io.File cf = new java.io.File(
                            getFilesDir(), "last_crash.txt");
                    if (cf.exists()) {
                        byte[] b = new byte[(int) Math.min(
                                cf.length(), 4000)];
                        try (java.io.FileInputStream in =
                                new java.io.FileInputStream(cf)) {
                            int n = in.read(b);
                            if (n > 0) crash = new String(b, 0, n,
                                    StandardCharsets.UTF_8);
                        }
                    }
                } catch (Throwable ignored) {}
            }
            if (crash.isEmpty()) return;
            prefs().edit().putBoolean("crash_unseen", false).apply();
            String[] lines = crash.split("\n");
            StringBuilder head = new StringBuilder();
            for (int i = 0; i < Math.min(lines.length, 8); i++)
                head.append(lines[i]).append("\n");
            final String full = crash;
            ui.postDelayed(() -> {
                try {
                    new AlertDialog.Builder(this, glassDialogTheme())
                            .setTitle("⚠ کرش قبلی ثبت شد")
                            .setMessage(head.toString()
                                    + "\nاز تنظیمات «کپی گزارش برای سازنده»"
                                    + " را بفرست تا درستش کنم.")
                            .setPositiveButton("کپی کرش", (d, w) -> {
                                ClipboardManager cm = (ClipboardManager)
                                        getSystemService(
                                                Context.CLIPBOARD_SERVICE);
                                cm.setPrimaryClip(ClipData.newPlainText(
                                        "crash", full));
                                toast("کرش کپی شد");
                            })
                            .setNegativeButton("بستن", null)
                            .show();
                } catch (Throwable ignored) {}
            }, 600);
        } catch (Throwable ignored) {}
    }

    @Override protected void onResume() {
        super.onResume();
        refresh();
    }

    private void tick() {
        if (isFinishing()) return;
        updateStatus();
        if (dftTab) updateDftCounters();
        ui.postDelayed(this::tick, 1000);
    }

    // ------------------------------------------------------------ storage

    private SharedPreferences prefs() {
        return getSharedPreferences("proxyapp", MODE_PRIVATE);
    }

    private void loadItems() {
        items.clear();
        boolean dropped = false;
        try {
            JSONArray arr = new JSONArray(prefs().getString("items", "[]"));
            // v1.22 migration: stored items of unsupported types
            // are dropped on load; the rest (settings, pingMs,
            // favorites) are preserved exactly.
            boolean[] kept = new boolean[arr.length()];
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.getJSONObject(i);
                if (!ProxyItem.isSupportedType(
                        o.optString("type", "http"))) {
                    dropped = true;
                    continue;
                }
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
                it.favorite = o.optBoolean("favorite", false);
                it.pingMs = o.optLong("pingMs", -1);
                items.add(it);
            }
            selected = ProxyItem.migratedSelection(kept,
                    prefs().getInt("selected",
                            items.isEmpty() ? -1 : 0));
        } catch (Throwable ignored) {
            selected = items.isEmpty() ? -1 : 0;
        }
        if (selected >= items.size()) selected = items.isEmpty() ? -1 : 0;
        // v1.29: stored pingMs were TCPing values. Real-delay
        // results must not inherit that label, so clear them once
        // and let the per-server real test refill them.
        if (!prefs().getBoolean("real_ping_v129", false)) {
            for (ProxyItem it : items) it.pingMs = -1;
            prefs().edit().putBoolean("real_ping_v129", true).apply();
            dropped = true;
        }
        if (dropped) saveItems();
    }

    private void saveItems() {
        try {
            JSONArray arr = new JSONArray();
            for (ProxyItem it : items) {
                JSONObject o = new JSONObject();
                o.put("type", it.type); o.put("name", it.name);
                o.put("host", it.host); o.put("port", it.port);
                o.put("username", it.username); o.put("password", it.password);
                o.put("wgConf", it.wgConf);
                o.put("raw", it.raw); o.put("security", it.security);
                o.put("favorite", it.favorite);
                o.put("pingMs", it.pingMs);
                arr.put(o);
            }
            prefs().edit().putString("items", arr.toString())
                    .putInt("selected", selected).apply();
        } catch (Throwable ignored) {}
    }

    // ------------------------------------------------------------ UI helpers

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density);
    }

    /** Page background: same navy glass gradient as gear menu. */
    private GradientDrawable glassPage() {
        return new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                new int[]{Color.argb(255, 24, 42, 72),
                        Color.argb(255, 8, 20, 42)});
    }

    /** Translucent glass card/row with light border. */
    private GradientDrawable glass(int radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(Color.argb(42, 255, 255, 255));
        g.setCornerRadius(dp(radiusDp));
        g.setStroke(dp(1), Color.argb(80, 190, 220, 255));
        return g;
    }

    /** Stronger blue glass for the selected/active element. */
    private GradientDrawable glassSel(int radiusDp) {
        GradientDrawable g = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                new int[]{Color.argb(150, 0, 140, 230),
                        Color.argb(110, 0, 90, 180)});
        g.setCornerRadius(dp(radiusDp));
        g.setStroke(dp(1), Color.argb(170, 160, 215, 255));
        return g;
    }

    private GradientDrawable bg(int color, int radiusDp) {
        // White/light fills become translucent glass (v1.26);
        // every filled shape gets the light glass border.
        GradientDrawable g = new GradientDrawable();
        g.setColor(color == Color.WHITE
                ? Color.argb(42, 255, 255, 255) : color);
        g.setCornerRadius(dp(radiusDp));
        if (color != Color.TRANSPARENT)
            g.setStroke(dp(1), Color.argb(80, 190, 220, 255));
        return g;
    }

    private GradientDrawable bgStroke(int color, int strokeColor, int radiusDp) {
        GradientDrawable g = bg(color, radiusDp);
        g.setStroke(dp(2), strokeColor);
        return g;
    }

    private TextView text(String s, int size, int color, Typeface tf) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(size);
        t.setTextColor(color);
        t.setTypeface(bold != null ? bold : tf); // bold everywhere
        t.setIncludeFontPadding(false);
        t.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        return t;
    }

    private Button button(String s, int bgColor, int fgColor) {
        Button b = new Button(this);
        b.setText(s);
        b.setTextSize(14);
        b.setTypeface(bold);
        b.setTextColor(fgColor);
        // Glass buttons everywhere (v1.26); accent/connect keep color.
        if (bgColor == SAND) b.setBackground(glass(14));
        else if (bgColor == AMBER) b.setBackground(glassSel(14));
        else b.setBackground(bg(bgColor, 14));
        b.setAllCaps(false);
        // Android Button defaults: minWidth 88dp, minHeight 48dp.
        // Never let them stretch icon/weighted buttons (v1.2 bug).
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        b.setIncludeFontPadding(false);
        b.setPadding(dp(10), dp(8), dp(10), dp(8));
        return b;
    }

    private LinearLayout row() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.HORIZONTAL);
        l.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }

    private LinearLayout.LayoutParams lp(int w, int h, int weight) {
        return new LinearLayout.LayoutParams(w, h, weight);
    }

    /** Weighted cell in a MATCH_PARENT row, fixed height, small gaps. */
    private LinearLayout.LayoutParams cell(int heightDp) {
        LinearLayout.LayoutParams p = lp(0, dp(heightDp), 1);
        p.setMargins(dp(3), 0, dp(3), 0);
        return p;
    }

    /** Fixed square icon button (header), never stretched. */
    private Button headerIcon(String label, int fgColor) {
        Button b = button(label, SAND, fgColor);
        b.setTextSize(16);
        b.setPadding(0, 0, 0, 0);
        b.setBackground(glass(19));
        LinearLayout.LayoutParams p = lp(dp(38), dp(38), 0);
        p.setMargins(dp(2), 0, dp(2), 0);
        b.setLayoutParams(p);
        return b;
    }

    /** Glass dialog style id (no generated R in manual build). */
    private int glassDialogTheme() {
        return getResources().getIdentifier(
                "GlassDialog", "style", getPackageName());
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_LONG).show();
    }

    // ------------------------------------------------------------ layout

    private void buildUi() {
        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        boolean home = !settingsTab && !apnTab && !dftTab;
        root.setBackground(glassPage());
        if (home) {
            buildSimpleHeader();
            ScrollView scroll = new ScrollView(this);
            scroll.setFillViewport(true);
            mainScroll = scroll;
            contentBox = new LinearLayout(this);
            contentBox.setOrientation(LinearLayout.VERTICAL);
            contentBox.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
            contentBox.setPadding(dp(14), dp(6), dp(14), dp(12));
            scroll.addView(contentBox, new ScrollView.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT));
            root.addView(scroll,
                    lp(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
            root.addView(realPingRow(),
                    lp(ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT, 0));
            root.addView(floatingBar(),
                    lp(ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT, 0));
            root.addView(bottomNav("home"),
                    lp(ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT, 0));
            setContentView(root);
            buildHome();
            return;
        }

        if (dftTab) {
            buildDftPage();
            return;
        }

        // Header: compact dark-navy bar like the reference image.
        // Explicit MATCH_PARENT widths everywhere: weighted children
        // inside a wrap-content parent measure unpredictably.
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.VERTICAL);
        header.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        header.setBackground(glassPage());
        header.setPadding(dp(14), dp(12), dp(14), dp(8));
        LinearLayout titleRow = row();
        TextView title = text("پروکسی‌لند 🛡", 24, Color.WHITE, bold);
        title.setSingleLine(true);
        title.setMaxLines(1);
        title.setEllipsize(android.text.TextUtils.TruncateAt.END);
        Button homeBtn = headerIcon("🏠", Color.WHITE);
        Button gearBtn = headerIcon("⚙️", Color.WHITE);
        Button menuBtn = headerIcon("⋮", Color.WHITE);
        Button addBtn = headerIcon("+", Color.WHITE);
        homeBtn.setOnClickListener(v -> { settingsTab = false; apnTab = false; dftTab = false; buildUi(); });
        gearBtn.setOnClickListener(v -> { settingsTab = true; apnTab = false; dftTab = false; buildUi(); });
        menuBtn.setOnClickListener(v -> mainMenuDialog());
        addBtn.setOnClickListener(v -> pasteDialog());
        // RTL: title at right, icons at left, exactly like reference.
        titleRow.addView(title, lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        titleRow.addView(addBtn);
        titleRow.addView(menuBtn);
        titleRow.addView(homeBtn);
        titleRow.addView(gearBtn);
        header.addView(titleRow,
                lp(ViewGroup.LayoutParams.MATCH_PARENT, dp(44), 0));
        TextView sub = text("پروکسی سریع و مطمئن —", 13, MUTED, regular);
        sub.setSingleLine(true);
        sub.setPadding(0, dp(4), 0, 0);
        header.addView(sub,
                lp(ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT, 0));
        TextView protos = text(
                "HTTP · HTTPS · SOCKS5 · WireGuard · VLESS · VMess · Trojan · Shadowsocks",
                11, MUTED, regular);
        protos.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        protos.setGravity(Gravity.END);
        protos.setMaxLines(2);
        header.addView(protos,
                lp(ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT, 0));
        // Page switch: 1 = servers, 2 = proxy.
        LinearLayout pages = row();
        pages.setPadding(dp(14), dp(2), dp(14), dp(8));
        Button page1 = button("🖥 صفحه ۱: سرورها",
                !apnTab && !settingsTab ? AMBER : SAND, Color.WHITE);
        Button page2 = button("🔀 صفحه ۲: پروکسی",
                apnTab ? AMBER : SAND, Color.WHITE);
        page1.setTextSize(13); page1.setSingleLine(true);
        page2.setTextSize(13); page2.setSingleLine(true);
        page1.setEllipsize(android.text.TextUtils.TruncateAt.END);
        page2.setEllipsize(android.text.TextUtils.TruncateAt.END);
        page1.setOnClickListener(v -> {
            settingsTab = false; apnTab = false; dftTab = false; buildUi();
        });
        page2.setOnClickListener(v -> {
            settingsTab = false; apnTab = true; dftTab = false; buildUi();
        });
        pages.addView(page1, cell(46));
        pages.addView(page2, cell(46));
        header.addView(pages,
                lp(ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT, 0));
        root.addView(header,
                lp(ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT, 0));

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        mainScroll = scroll;
        contentBox = new LinearLayout(this);
        contentBox.setOrientation(LinearLayout.VERTICAL);
        contentBox.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        contentBox.setPadding(dp(14), dp(10), dp(14), dp(12));
        scroll.addView(contentBox,
                new ScrollView.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(scroll, lp(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));

        root.addView(bottomNav(settingsTab ? "settings" : "servers"),
                lp(ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT, 0));

        setContentView(root);
        if (settingsTab) buildSettings();
        else if (apnTab) buildProxyPage();
        else buildHome();
    }


    /** Page 1 top bar: ⋮ + 🔍 | فایل کانفیگ | ⚙️ (glass). */
    private void buildSimpleHeader() {
        LinearLayout bar = row();
        bar.setBackground(glassPage());
        bar.setPadding(dp(10), dp(10), dp(10), dp(4));
        Button menu = lightIcon("⋮");
        Button add = lightIcon("+");
        Button searchBtn = lightIcon("🔍");
        TextView title = text("فایل کانفیگ", 21, L_INK, bold);
        title.setSingleLine(true);
        title.setGravity(Gravity.CENTER);
        Button gear = lightIcon("⚙️");
        // Fixed-size round gear (v1.22): never stretched by the
        // weighted title, glyph never truncated in RTL.
        gear.setTextSize(20);
        gear.setSingleLine(true);
        gear.setBackground(glass(22));
        gear.setLayoutParams(lp(dp(44), dp(44), 0));
        menu.setOnClickListener(v -> mainMenuDialog());
        add.setOnClickListener(v -> addMenuDialog());
        searchBtn.setOnClickListener(v -> {
            searchVisible = !searchVisible;
            if (!searchVisible) search = "";
            buildUi();
        });
        gear.setOnClickListener(v -> gearMenuDialog());
        // RTL row: first added is rightmost (⚙️), icons end at left.
        bar.addView(gear);
        bar.addView(title, lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        bar.addView(searchBtn);
        bar.addView(add);
        bar.addView(menu);
        root.addView(bar, lp(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0));
    }

    private Button lightIcon(String label) {
        Button b = button(label, Color.TRANSPARENT, L_INK);
        b.setBackground(glass(21));
        b.setTextSize(19);
        b.setPadding(0, 0, 0, 0);
        LinearLayout.LayoutParams p = lp(dp(42), dp(44), 0);
        b.setLayoutParams(p);
        return b;
    }

    private void addMenuDialog() {
        new AlertDialog.Builder(this, glassDialogTheme())
                .setTitle("افزودن کانفیگ")
                .setItems(new CharSequence[]{
                        "📋 چسباندن لیست", "🔗 لینک اشتراک",
                        "🛡 کانفیگ WireGuard", "⬇ دریافت / بروزرسانی اشتراک"},
                        (d, w) -> {
                            if (w == 0) pasteDialog();
                            else if (w == 1) subscriptionDialog();
                            else if (w == 2) wgDialog();
                            else {
                                String url = prefs().getString("sub_url", "");
                                if (url.isEmpty()) subscriptionDialog();
                                else fetchSubscription(url);
                            }
                        }).show();
    }

    /**
     * Gear menu (v1.25): glass theme, bold text. Only creator
     * report, VPN/Proxy mode and excluded apps remain; page 2,
     * test-all, sort, settings and subscriptions entries removed
     * at the user's request. Connection logic untouched.
     */
    private void gearMenuDialog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        box.setPadding(dp(18), dp(16), dp(18), dp(12));
        GradientDrawable glass = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                new int[]{Color.argb(235, 24, 42, 72),
                        Color.argb(215, 10, 24, 48)});
        glass.setCornerRadius(dp(26));
        glass.setStroke(dp(1), Color.argb(150, 160, 210, 255));
        box.setBackground(glass);
        TextView title = text("⚙️ پروکسی‌لند", 20, Color.WHITE, bold);
        title.setPadding(0, 0, 0, dp(8));
        box.addView(title);
        String[] labels = {
                "📋 کپی گزارش برای سازنده",
                "🛡 حالت VPN" + (!proxyMode ? "  ✔ فعلی" : ""),
                "🔀 حالت پروکسی" + (proxyMode ? "  ✔ فعلی" : ""),
                "📱 برنامه‌های مستثنا از VPN (" + excludedApps().size() + ")"};
        AlertDialog dialog = new AlertDialog.Builder(this, glassDialogTheme())
                .setView(box).create();
        for (int i = 0; i < labels.length; i++) {
            final int w = i;
            TextView item = text(labels[i], 17, Color.WHITE, bold);
            item.setGravity(Gravity.CENTER_VERTICAL);
            item.setMinHeight(dp(54));
            item.setPadding(dp(12), dp(10), dp(12), dp(10));
            GradientDrawable rowBg = new GradientDrawable();
            rowBg.setColor(Color.argb(52, 255, 255, 255));
            rowBg.setCornerRadius(dp(16));
            rowBg.setStroke(dp(1), Color.argb(70, 255, 255, 255));
            item.setBackground(rowBg);
            LinearLayout.LayoutParams ip = lp(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(54), 0);
            ip.topMargin = dp(8);
            item.setOnClickListener(v -> {
                dialog.dismiss();
                if (w == 0) copyReport();
                else if (w == 1) {
                    if (!proxyMode) toast("حالت VPN فعال است");
                    else setProxyMode(false);
                } else if (w == 2) {
                    if (proxyMode) toast("حالت پروکسی فعال است");
                    else setProxyMode(true);
                } else splitAppsDialog();
            });
            box.addView(item, ip);
        }
        dialog.show();
        if (dialog.getWindow() != null)
            dialog.getWindow().setBackgroundDrawable(
                    new android.graphics.drawable.ColorDrawable(
                            Color.TRANSPARENT));
    }

    /**
     * v1.28: real-ping chip in the corner of the main page.
     * Tap runs one HTTPS request to api.ip.sb/geoip through the
     * current connection (VPN TUN, or local SOCKS in proxy mode)
     * on a dedicated background thread: the UI never blocks, taps
     * while a test runs are ignored, and the result stays put
     * across the 1s status refresh. Connection logic untouched.
     */
    private View realPingRow() {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        row.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
        row.setPadding(dp(14), dp(2), dp(14), dp(2));
        row.setBackground(glassPage());
        realPingBtn = button(realPingLabel, Color.TRANSPARENT, L_INK);
        realPingBtn.setBackground(glass(22));
        realPingBtn.setTextSize(13);
        realPingBtn.setSingleLine(true);
        realPingBtn.setEllipsize(android.text.TextUtils.TruncateAt.END);
        realPingBtn.setPadding(dp(14), dp(6), dp(14), dp(6));
        realPingBtn.setMinHeight(dp(40));
        realPingBtn.setMinimumHeight(dp(40));
        realPingBtn.setOnClickListener(v -> runRealPing());
        row.addView(realPingBtn, lp(ViewGroup.LayoutParams.WRAP_CONTENT,
                dp(40), 0));
        return row;
    }

    private void runRealPing() {
        if (realPingBusy) return; // one test at a time, no queue
        realPingBusy = true;
        realPingLabel = "🌐 پینگ واقعی: در حال تست…";
        updateRealPingBtn();
        final boolean running = ProxyVpnService.isRunning();
        final boolean viaProxy = running && ProxyVpnService.proxyMode;
        realPingPool.execute(() -> {
            String label;
            try {
                long t0 = System.nanoTime();
                java.net.URL url = new java.net.URL(
                        "https://api.ip.sb/geoip?t="
                                + System.currentTimeMillis());
                HttpURLConnection c = viaProxy
                        ? (HttpURLConnection) url.openConnection(
                                new java.net.Proxy(java.net.Proxy.Type.SOCKS,
                                        new java.net.InetSocketAddress(
                                                "127.0.0.1", 10808)))
                        : (HttpURLConnection) url.openConnection();
                c.setConnectTimeout(6000);
                c.setReadTimeout(6000);
                c.setUseCaches(false);
                c.setRequestProperty("Cache-Control", "no-cache");
                c.setRequestProperty("User-Agent", "ProxyLand");
                int code = c.getResponseCode();
                StringBuilder body = new StringBuilder();
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(
                                code >= 200 && code < 300
                                        ? c.getInputStream()
                                        : c.getErrorStream(),
                                StandardCharsets.UTF_8))) {
                    char[] buf = new char[1024];
                    int n;
                    while ((n = br.read(buf)) > 0
                            && body.length() < 8192)
                        body.append(buf, 0, n);
                } finally {
                    c.disconnect();
                }
                long ms = (System.nanoTime() - t0) / 1000000;
                if (code < 200 || code >= 300)
                    throw new java.io.IOException("HTTP " + code);
                String cc = TunLogic.geoField(body.toString(),
                        "country_code");
                if (cc.isEmpty())
                    cc = TunLogic.geoField(body.toString(), "country");
                label = "🌐 پینگ واقعی: " + ms + " ms"
                        + (cc.isEmpty() ? "" : " • " + cc)
                        + (running ? "" : " • مستقیم");
            } catch (Throwable e) {
                label = "🌐 پینگ واقعی: ناموفق";
            }
            final String done = label;
            ui.post(() -> {
                realPingBusy = false;
                realPingLabel = done;
                updateRealPingBtn();
            });
        });
    }

    private void updateRealPingBtn() {
        if (realPingBtn == null) return;
        realPingBtn.setText(realPingLabel);
        realPingBtn.setAlpha(realPingBusy ? 0.65f : 1f);
    }

    /** Floating status pill + round orange connect button. */
    private View floatingBar() {
        LinearLayout wrap = new LinearLayout(this);
        wrap.setOrientation(LinearLayout.HORIZONTAL);
        wrap.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        wrap.setGravity(Gravity.CENTER_VERTICAL);
        wrap.setPadding(dp(14), dp(6), dp(14), dp(12));
        wrap.setBackground(glassPage());
        LinearLayout pill = new LinearLayout(this);
        pill.setOrientation(LinearLayout.VERTICAL);
        pill.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        pill.setBackground(glass(28));
        pill.setPadding(dp(18), dp(10), dp(18), dp(10));
        statusTitle = text("آماده اتصال", 15, L_INK, bold);
        statusTitle.setSingleLine(true);
        statusTitle.setEllipsize(android.text.TextUtils.TruncateAt.END);
        statusSub = text("", 12, L_MUTED, regular);
        statusSub.setSingleLine(true);
        statusSub.setEllipsize(android.text.TextUtils.TruncateAt.END);
        trafficText = text("", 11, L_MUTED, regular);
        trafficText.setSingleLine(true);
        trafficText.setEllipsize(android.text.TextUtils.TruncateAt.END);
        pill.addView(statusTitle);
        pill.addView(statusSub);
        pill.addView(trafficText);
        pill.setOnClickListener(v -> {
            // Connected: real ping of the live connection (chip).
            if (ProxyVpnService.isRunning()) runRealPing();
        });
        connectBtn = button("▶", L_ORANGE, Color.WHITE);
        connectBtn.setTextSize(20);
        connectBtn.setPadding(0, 0, 0, 0);
        connectBtn.setBackground(bg(L_ORANGE, 30));
        LinearLayout.LayoutParams cp = lp(dp(60), dp(60), 0);
        cp.setMargins(dp(10), 0, 0, 0);
        connectBtn.setLayoutParams(cp);
        connectBtn.setOnClickListener(v -> toggleConnect());
        wrap.addView(pill, lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        wrap.addView(connectBtn);
        return wrap;
    }

    private void buildHome() {
        // Simple tidy list: pill tabs, optional search, flat rows.
        // Import/mode/split/settings live in + and ⚙️ menus;
        // connect lives in the floating pill. Nothing removed.
        int alive = 0, favs = 0;
        for (ProxyItem it : items) {
            if (it.pingMs > 0) alive++;
            if (it.favorite) favs++;
        }
        LinearLayout tabs = row();
        tabs.setBackground(glass(26));
        tabs.setPadding(dp(5), dp(5), dp(5), dp(5));
        tabs.addView(tabPill("همه", items.size(), "all"), cell(42));
        tabs.addView(subsTabPill(), cell(42));
        contentBox.addView(tabs, lp(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0));

        if (searchVisible) {
            EditText searchBox = new EditText(this);
            searchBox.setHint("🔍 جستجوی کانفیگ…");
            searchBox.setTypeface(bold);
            searchBox.setTextSize(14);
            searchBox.setBackground(glass(22));
            searchBox.setTextColor(L_INK);
            searchBox.setHintTextColor(L_MUTED);
            searchBox.setSingleLine(true);
            searchBox.setMinHeight(dp(48));
            searchBox.setMinimumHeight(dp(48));
            searchBox.setIncludeFontPadding(false);
            searchBox.setPadding(dp(14), dp(10), dp(14), dp(10));
            searchBox.setText(search);
            searchBox.setSelection(search.length());
            searchBox.addTextChangedListener(new TextWatcher() {
                @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
                @Override public void onTextChanged(CharSequence s, int a, int b, int c) {
                    search = s.toString();
                    renderList();
                }
                @Override public void afterTextChanged(Editable s) {}
            });
            LinearLayout.LayoutParams sp = lp(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(50), 0);
            sp.topMargin = dp(10);
            contentBox.addView(searchBox, sp);
        }

        countText = text("", 12, L_MUTED, regular);
        countText.setSingleLine(true);
        countText.setPadding(dp(4), dp(8), dp(4), 0);
        contentBox.addView(countText,
                lp(ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT, 0));

        listBox = new LinearLayout(this);
        listBox.setOrientation(LinearLayout.VERTICAL);
        listBox.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        listBox.setBackground(glass(18));
        LinearLayout.LayoutParams lbp = lp(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0);
        lbp.topMargin = dp(6);
        contentBox.addView(listBox, lbp);

        renderList();
        updateStatus();
    }

    /** Middle tab: subscription list instead of the alive count. */
    private Button subsTabPill() {
        Button b = button("اشتراک‌ها", Color.TRANSPARENT, L_MUTED);
        b.setTextSize(13);
        b.setSingleLine(true);
        b.setPadding(dp(4), dp(6), dp(4), dp(6));
        b.setOnClickListener(v -> subscriptionsDialog());
        return b;
    }

    private Button tabPill(String label, int count, String value) {
        boolean active = filter.equals(value);
        Button b = button(count + "  " + label,
                Color.TRANSPARENT, active ? Color.WHITE : L_MUTED);
        if (active) b.setBackground(glassSel(21));
        b.setTextSize(13);
        b.setSingleLine(true);
        b.setPadding(dp(4), dp(6), dp(4), dp(6));
        b.setOnClickListener(v -> { filter = value; buildUi(); });
        return b;
    }

    private Button chip(String label, String value) {
        boolean active = filter.equals(value);
        Button b = button(label, active ? AMBER : SAND, Color.WHITE);
        b.setTextSize(13);
        b.setSingleLine(true);
        b.setPadding(dp(4), dp(6), dp(4), dp(6));
        b.setOnClickListener(v -> { filter = value; buildUi(); });
        return b;
    }

    private Button navButton(String label) {
        Button b = button(label, SAND, Color.WHITE);
        b.setTextSize(12);
        b.setMaxLines(2);
        b.setPadding(dp(2), dp(4), dp(2), dp(4));
        return b;
    }

    private void sortDialog() {
        new AlertDialog.Builder(this, glassDialogTheme())
                .setTitle("مرتب کردن کانفیگ‌ها")
                .setItems(new CharSequence[]{
                        "⚡ پینگ (کم به زیاد)", "⭐ منتخب‌ها اول",
                        "🔤 نام", "🏷 نوع کانفیگ"},
                        (d, w) -> sortItems(w))
                .show();
    }

    private void sortItems(int mode) {
        if (items.isEmpty()) { toast("لیست خالیه"); return; }
        ProxyItem selItem = selected >= 0 && selected < items.size()
                ? items.get(selected) : null;
        java.util.Collections.sort(items, (a, b) -> {
            switch (mode) {
                case 1:
                    if (a.favorite != b.favorite) return a.favorite ? -1 : 1;
                    return pingRank(a) - pingRank(b);
                case 2:
                    return a.displayName().compareToIgnoreCase(b.displayName());
                case 3: {
                    int t = a.typeLabel().compareTo(b.typeLabel());
                    return t != 0 ? t : pingRank(a) - pingRank(b);
                }
                default:
                    return pingRank(a) - pingRank(b);
            }
        });
        selected = selItem == null ? -1 : items.indexOf(selItem);
        saveItems();
        settingsTab = false; apnTab = false; dftTab = false;
        buildUi();
        toast("مرتب شد");
    }

    private static int pingRank(ProxyItem it) {
        if (it.pingMs > 0) return (int) Math.min(it.pingMs, 100000);
        if (it.pingMs == -2) return 200000;      // failed last
        return 150000;                            // untested before failed
    }

    private void subscriptionsDialog() {
        String url = prefs().getString("sub_url", "");
        String msg = url.isEmpty()
                ? "هنوز اشتراکی ثبت نشده. لینک اشتراک را بده تا کانفیگ‌ها گرفته شوند."
                : "یک اشتراک ثبت شده و " + items.size()
                        + " کانفیگ در لیست است. لینک فقط داخل برنامه می‌ماند.";
        AlertDialog.Builder b = new AlertDialog.Builder(this, glassDialogTheme())
                .setTitle("🔗 اشتراک‌ها")
                .setMessage(msg)
                .setPositiveButton(url.isEmpty() ? "افزودن اشتراک" : "بروزرسانی",
                        (d, w) -> {
                            if (url.isEmpty()) subscriptionDialog();
                            else fetchSubscription(url);
                        })
                .setNegativeButton("بستن", null);
        if (!url.isEmpty()) {
            b.setNeutralButton("تغییر / حذف لینک", (d, w) ->
                    new AlertDialog.Builder(this, glassDialogTheme())
                            .setTitle("لینک اشتراک")
                            .setItems(new CharSequence[]{
                                    "✏️ تغییر لینک", "🗑 حذف اشتراک"},
                                    (d2, w2) -> {
                                        if (w2 == 0) subscriptionDialog();
                                        else {
                                            prefs().edit().remove("sub_url").apply();
                                            toast("اشتراک حذف شد");
                                            buildUi();
                                        }
                                    }).show());
        }
        b.show();
    }

    private void setProxyMode(boolean proxy) {
        if (ProxyVpnService.isRunning()) {
            toast("برای عوض کردن حالت اول اتصال را قطع کن");
            return;
        }
        proxyMode = proxy;
        prefs().edit().putBoolean("proxy_mode", proxy).apply();
        buildUi();
    }

    private Set<String> excludedApps() {
        return new HashSet<>(prefs().getStringSet(
                "excluded_apps", new HashSet<>()));
    }

    /** Per-app split tunneling: pick apps that bypass the VPN. */
    private void splitAppsDialog() {
        toast("در حال گرفتن لیست برنامه‌ها…");
        pool.execute(() -> {
            PackageManager pm = getPackageManager();
            List<ApplicationInfo> apps = new ArrayList<>();
            for (ApplicationInfo ai : pm.getInstalledApplications(0)) {
                if (ai.packageName.equals(getPackageName())) continue;
                boolean system = (ai.flags
                        & ApplicationInfo.FLAG_SYSTEM) != 0;
                boolean updatedSystem = (ai.flags
                        & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0;
                if (system && !updatedSystem) continue;
                if (pm.getLaunchIntentForPackage(ai.packageName) == null) {
                    continue;
                }
                apps.add(ai);
            }
            apps.sort((a, b) -> String.valueOf(pm.getApplicationLabel(a))
                    .compareToIgnoreCase(
                            String.valueOf(pm.getApplicationLabel(b))));
            Set<String> excluded = excludedApps();
            String[] labels = new String[apps.size()];
            boolean[] checked = new boolean[apps.size()];
            for (int i = 0; i < apps.size(); i++) {
                labels[i] = pm.getApplicationLabel(apps.get(i))
                        + "\n" + apps.get(i).packageName;
                checked[i] = excluded.contains(apps.get(i).packageName);
            }
            ui.post(() -> new AlertDialog.Builder(this, glassDialogTheme())
                    .setTitle("📱 برنامه‌های مستثنا از VPN")
                    .setMessage("برنامه‌های تیک‌خورده مستقیم وصل می‌شوند و از VPN رد نمی‌شوند. تغییر از اتصال بعدی اعمال می‌شود.")
                    .setMultiChoiceItems(labels, checked, (d, w, isChecked) -> {
                        if (isChecked) excluded.add(apps.get(w).packageName);
                        else excluded.remove(apps.get(w).packageName);
                    })
                    .setPositiveButton("ذخیره", (d, w) -> {
                        prefs().edit().putStringSet(
                                "excluded_apps", excluded).apply();
                        toast(excluded.size() + " برنامه مستثنا شد");
                        buildUi();
                    })
                    .setNegativeButton("لغو", null)
                    .show());
        });
    }


    // ------------------------------------------------------------ ⋮ menu

    /** Config menu (v1.27): striking glass, sections clearly
     *  separated into glowing glass cards. Actions unchanged. */
    private void mainMenuDialog() {
        String[] labels = {
                "🔄 راه‌اندازی مجدد خدمات",
                "🗑 حذف تمام کانفیگ‌های گروه فعلی",
                "🧹 حذف کانفیگ‌های تکراری گروه فعلی",
                "🚫 حذف کانفیگ‌های نامعتبر گروه فعلی (ابتدا آزمایش کنید)",
                "📋 صادر کردن کانفیگ‌ها به کلیپ‌بورد",
                "🎯 یافتن پیکربندی انتخاب‌شده",
                "⇅ مرتب‌سازی بر اساس نتایج آزمایش",
                "🌐 پینگ واقعی همه سرورها",
                "↻ به‌روزرسانی گروه فعلی اشتراک",
                "↻ به‌روزرسانی گروه فعلی اشتراک (بیشتر)"};
        // Section title, accent color, first item, item count.
        Object[][] sections = {
                {"⚙️ خدمات", Color.parseColor("#00E5FF"), 0, 1},
                {"🗑 حذف و پاک‌سازی", Color.parseColor("#FF4D6D"), 1, 3},
                {"📋 خروجی و یافتن", Color.parseColor("#FFB300"), 4, 2},
                {"⚡ آزمایش و مرتب‌سازی", Color.parseColor("#2BFF6A"), 6, 2},
                {"🔗 اشتراک", Color.parseColor("#B388FF"), 8, 2}};
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        box.setPadding(dp(14), dp(14), dp(14), dp(8));
        box.setBackground(new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                new int[]{Color.parseColor("#123A6E"),
                        Color.parseColor("#071A38"),
                        Color.parseColor("#0B2B5C")}));
        TextView title = text("✨ منوی کانفیگ‌ها", 21, Color.WHITE, bold);
        title.setGravity(Gravity.RIGHT);
        title.setPadding(dp(4), 0, dp(4), dp(12));
        box.addView(title, lp(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0));
        AlertDialog[] holder = new AlertDialog[1];
        for (Object[] sec : sections) {
            int accent = (Integer) sec[1];
            int first = (Integer) sec[2];
            int count = (Integer) sec[3];
            LinearLayout card = new LinearLayout(this);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
            card.setPadding(dp(10), dp(10), dp(10), dp(10));
            GradientDrawable cardBg = new GradientDrawable(
                    GradientDrawable.Orientation.TL_BR,
                    new int[]{Color.argb(72, Color.red(accent),
                                    Color.green(accent), Color.blue(accent)),
                            Color.argb(34, 255, 255, 255)});
            cardBg.setCornerRadius(dp(20));
            cardBg.setStroke(dp(2), Color.argb(210, Color.red(accent),
                    Color.green(accent), Color.blue(accent)));
            card.setBackground(cardBg);
            TextView head = text((String) sec[0], 15, accent, bold);
            head.setGravity(Gravity.RIGHT);
            head.setPadding(dp(6), 0, dp(6), dp(8));
            card.addView(head, lp(ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT, 0));
            for (int i = first; i < first + count; i++) {
                final int w = i;
                LinearLayout itemRow = row();
                itemRow.setPadding(dp(10), dp(11), dp(10), dp(11));
                GradientDrawable rowBg = new GradientDrawable();
                rowBg.setColor(Color.argb(58, 255, 255, 255));
                rowBg.setCornerRadius(dp(14));
                rowBg.setStroke(dp(1), Color.argb(120, 210, 235, 255));
                itemRow.setBackground(rowBg);
                View bar = new View(this);
                GradientDrawable barBg = new GradientDrawable();
                barBg.setColor(accent);
                barBg.setCornerRadius(dp(3));
                bar.setBackground(barBg);
                LinearLayout.LayoutParams barLp = lp(dp(5), dp(30), 0);
                barLp.setMargins(dp(8), 0, 0, 0);
                itemRow.addView(bar, barLp);
                TextView label = text(labels[w], 16, Color.WHITE, bold);
                label.setGravity(Gravity.RIGHT | Gravity.CENTER_VERTICAL);
                label.setLineSpacing(dp(2), 1f);
                itemRow.addView(label, lp(0,
                        ViewGroup.LayoutParams.WRAP_CONTENT, 1));
                TextView chevron = text("‹", 20, accent, bold);
                chevron.setGravity(Gravity.CENTER);
                itemRow.addView(chevron, lp(dp(22),
                        ViewGroup.LayoutParams.WRAP_CONTENT, 0));
                itemRow.setOnClickListener(v -> {
                    if (holder[0] != null) holder[0].dismiss();
                    switch (w) {
                        case 0: restartService(); break;
                        case 1: deleteAllConfigs(); break;
                        case 2: deleteDuplicates(); break;
                        case 3: deleteInvalid(); break;
                        case 4: exportToClipboard(); break;
                        case 5: findSelected(); break;
                        case 6: sortItems(0); break;
                        case 7: testAll(false); break;
                        case 8: updateSubscription(false); break;
                        case 9: updateSubscription(true); break;
                    }
                });
                LinearLayout.LayoutParams rowLp = lp(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT, 0);
                if (i > first) rowLp.setMargins(0, dp(7), 0, 0);
                card.addView(itemRow, rowLp);
            }
            LinearLayout.LayoutParams cardLp = lp(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT, 0);
            cardLp.setMargins(0, 0, 0, dp(12));
            box.addView(card, cardLp);
        }
        ScrollView scroll = new ScrollView(this);
        scroll.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        scroll.addView(box, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        AlertDialog dialog = new AlertDialog.Builder(
                this, glassDialogTheme())
                .setView(scroll)
                .setNegativeButton("بستن", null)
                .create();
        holder[0] = dialog;
        dialog.show();
        if (dialog.getWindow() != null) {
            GradientDrawable winBg = new GradientDrawable(
                    GradientDrawable.Orientation.TL_BR,
                    new int[]{Color.parseColor("#123A6E"),
                            Color.parseColor("#071A38")});
            winBg.setCornerRadius(dp(24));
            winBg.setStroke(dp(2), Color.argb(200, 120, 210, 255));
            dialog.getWindow().setBackgroundDrawable(winBg);
        }
    }

    private void restartService() {
        if (!ProxyVpnService.isRunning()) {
            toast("خدمات روشن نیست؛ اول اتصال را شروع کن");
            return;
        }
        ProxyVpnService.stopService(this);
        toast("در حال راه‌اندازی مجدد خدمات…");
        ui.postDelayed(() -> {
            if (selected >= 0 && selected < items.size()) {
                if (proxyMode) startEngine();
                else {
                    Intent prepare = VpnService.prepare(this);
                    if (prepare != null) startActivityForResult(prepare, 42);
                    else startEngine();
                }
            }
            refresh();
        }, 900);
    }

    private void deleteAllConfigs() {
        if (items.isEmpty()) { toast("لیست خالیه"); return; }
        new AlertDialog.Builder(this, glassDialogTheme())
                .setTitle("حذف تمام کانفیگ‌ها؟")
                .setMessage(items.size() + " کانفیگ حذف می‌شود.")
                .setPositiveButton("حذف کن", (d, w) -> {
                    items.clear(); selected = -1;
                    saveItems(); buildUi();
                })
                .setNegativeButton("نه", null).show();
    }

    private void deleteDuplicates() {
        Set<String> seen = new HashSet<>();
        ProxyItem selItem = selected >= 0 && selected < items.size()
                ? items.get(selected) : null;
        int before = items.size();
        items.removeIf(it -> !seen.add(it.key()));
        selected = selItem == null ? -1 : items.indexOf(selItem);
        if (selected < 0 && !items.isEmpty()) selected = 0;
        saveItems(); buildUi();
        toast((before - items.size()) + " کانفیگ تکراری حذف شد");
    }

    private void deleteInvalid() {
        boolean anyTested = false;
        for (ProxyItem it : items) if (it.pingMs != -1) anyTested = true;
        if (!anyTested) {
            toast("اول آزمایش کن؛ هنوز نتیجه‌ای نیست");
            return;
        }
        ProxyItem selItem = selected >= 0 && selected < items.size()
                ? items.get(selected) : null;
        int before = items.size();
        items.removeIf(it -> it.pingMs == -2);
        selected = selItem == null ? -1 : items.indexOf(selItem);
        if (selected < 0 && !items.isEmpty()) selected = 0;
        saveItems(); buildUi();
        toast((before - items.size()) + " کانفیگ نامعتبر حذف شد");
    }

    private void exportToClipboard() {
        if (items.isEmpty()) { toast("لیست خالیه"); return; }
        StringBuilder sb = new StringBuilder();
        for (ProxyItem it : items) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(it.exportLink());
        }
        ClipboardManager cm = (ClipboardManager)
                getSystemService(Context.CLIPBOARD_SERVICE);
        cm.setPrimaryClip(ClipData.newPlainText("configs", sb.toString()));
        toast(items.size() + " کانفیگ به کلیپ‌بورد صادر شد");
    }

    private void findSelected() {
        if (selected < 0 || selected >= items.size()) {
            toast("کانفیگی انتخاب نشده");
            return;
        }
        filter = "all"; search = ""; settingsTab = false; apnTab = false; dftTab = false;
        collapsedSections.remove(items.get(selected).type);
        buildUi();
        ui.postDelayed(() -> {
            if (listBox == null || mainScroll == null) return;
            for (int i = 0; i < listBox.getChildCount(); i++) {
                View child = listBox.getChildAt(i);
                if (child.getTag() instanceof Integer
                        && (Integer) child.getTag() == selected) {
                    mainScroll.smoothScrollTo(0,
                            Math.max(0, child.getTop()
                                    + contentBox.getTop() - dp(80)));
                    break;
                }
            }
            toast("پیکربندی انتخاب‌شده: "
                    + items.get(selected).displayName());
        }, 150);
    }

    private void updateSubscription(boolean more) {
        String url = prefs().getString("sub_url", "");
        if (!more) {
            if (url.isEmpty()) subscriptionDialog();
            else fetchSubscription(url);
            return;
        }
        new AlertDialog.Builder(this, glassDialogTheme())
                .setTitle("به‌روزرسانی اشتراک (بیشتر)")
                .setItems(new CharSequence[]{
                        "↻ به‌روزرسانی همین اشتراک",
                        "✏️ تغییر لینک اشتراک",
                        "🔗 اشتراک‌ها",
                        "🗑 حذف لینک اشتراک"},
                        (d, w) -> {
                            if (w == 0) {
                                if (url.isEmpty()) subscriptionDialog();
                                else fetchSubscription(url);
                            } else if (w == 1) subscriptionDialog();
                            else if (w == 2) subscriptionsDialog();
                            else {
                                prefs().edit().remove("sub_url").apply();
                                toast("لینک اشتراک حذف شد");
                                buildUi();
                            }
                        }).show();
    }


    // ------------------------------------------------------------ page 2

    /** Page 2: proxy section only (v1.10). */
    private void buildProxyPage() {
        // ---- Proxy section
        LinearLayout proxy = sectionCard("🔀 بخش پروکسی");
        ProxyItem sel = selected >= 0 && selected < items.size()
                ? items.get(selected) : null;
        boolean running = ProxyVpnService.isRunning();
        TextView selText = text(sel == null
                ? "کانفیگی انتخاب نشده — از صفحه ۱ یک سرور انتخاب کن."
                : (running ? "✔ متصل است: " : "سرور انتخاب‌شده: ")
                        + sel.typeSecurityLabel() + " — "
                        + sel.displayName()
                        + "\n" + sel.host + " : " + sel.port,
                13, MUTED, regular);
        selText.setMaxLines(3);
        proxy.addView(selText);
        LinearLayout modeRow = row();
        modeRow.setPadding(0, dp(10), 0, 0);
        Button vpnBtn = button("🛡 حالت VPN",
                !proxyMode ? AMBER : SAND, Color.WHITE);
        Button proxyBtn = button("🔀 حالت پروکسی",
                proxyMode ? AMBER : SAND, Color.WHITE);
        vpnBtn.setTextSize(13); vpnBtn.setSingleLine(true);
        proxyBtn.setTextSize(13); proxyBtn.setSingleLine(true);
        vpnBtn.setOnClickListener(v -> setProxyMode(false));
        proxyBtn.setOnClickListener(v -> setProxyMode(true));
        modeRow.addView(vpnBtn, cell(48));
        modeRow.addView(proxyBtn, cell(48));
        proxy.addView(modeRow,
                lp(ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT, 0));
        TextView modeNote = text(proxyMode
                ? "حالت پروکسی: VPN روشن نمی‌شود؛ فقط برنامه‌ای که پروکسی محلی را قبول کند از آن رد می‌شود."
                : "حالت VPN: همه برنامه‌ها از کانفیگ انتخاب‌شده رد می‌شوند، جز برنامه‌های مستثنا.",
                12, MUTED, regular);
        modeNote.setPadding(0, dp(6), 0, 0);
        proxy.addView(modeNote);
        TextView local = text("پروکسی محلی (حالت پروکسی):\n"
                + "SOCKS5  127.0.0.1 : 10808\n"
                + "HTTP  127.0.0.1 : 10809", 13, INK, medium);
        local.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        local.setGravity(Gravity.END);
        local.setPadding(0, dp(10), 0, 0);
        proxy.addView(local);
        Button copyLocal = button("📋 کپی آدرس پروکسی محلی",
                SAND, Color.WHITE);
        copyLocal.setSingleLine(true);
        copyLocal.setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager)
                    getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("proxy",
                    "socks5://127.0.0.1:10808\nhttp://127.0.0.1:10809"));
            toast("آدرس پروکسی محلی کپی شد");
        });
        LinearLayout.LayoutParams clp = lp(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(48), 0);
        clp.topMargin = dp(8);
        proxy.addView(copyLocal, clp);
        Button splitBtn = button("📱 برنامه‌های مستثنا از VPN ("
                + excludedApps().size() + ")", SAND, Color.WHITE);
        splitBtn.setSingleLine(true);
        splitBtn.setEllipsize(android.text.TextUtils.TruncateAt.END);
        splitBtn.setOnClickListener(v -> splitAppsDialog());
        LinearLayout.LayoutParams sbp = lp(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(48), 0);
        sbp.topMargin = dp(8);
        proxy.addView(splitBtn, sbp);
        Button connect2 = button(running ? "⏸ قطع اتصال"
                : proxyMode ? "▶ شروع پروکسی" : "▶ شروع VPN",
                running ? RED : AMBER, Color.WHITE);
        connect2.setTextSize(16);
        connect2.setSingleLine(true);
        connect2.setOnClickListener(v -> {
            toggleConnect();
            ui.postDelayed(this::buildUi, 600);
        });
        LinearLayout.LayoutParams c2p = lp(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(54), 0);
        c2p.topMargin = dp(10);
        proxy.addView(connect2, c2p);
        LinearLayout.LayoutParams pp = lp(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0);
        pp.topMargin = dp(12);
        contentBox.addView(proxy, pp);
    }

    private LinearLayout sectionCard(String title) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        card.setBackground(glass(22));
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        TextView h = text(title, 17, Color.WHITE, bold);
        h.setSingleLine(true);
        h.setPadding(0, 0, 0, dp(8));
        card.addView(h);
        return card;
    }

    private int storedMtu() {
        return TunLogic.sanitizeMtu(prefs().getInt("tun_mtu",
                TunLogic.MTU_DEFAULT));
    }

    private void saveMtu(int mtu) {
        prefs().edit().putInt("tun_mtu", mtu).apply();
        toast(ProxyVpnService.isRunning()
                ? "MTU ذخیره شد؛ بعد از قطع و وصل دوباره اعمال می‌شود"
                : "MTU ذخیره شد؛ با اتصال بعدی اعمال می‌شود");
        buildUi();
    }

    /** MTU SETTINGS card: preset chips + custom numeric field.
     *  Honest scope: VPN tunnel MTU, not the phone's own
     *  network MTU; applies on next connect. */
    private LinearLayout mtuSettingsCard() {
        int current = storedMtu();
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        card.setBackground(glass(22));
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        LinearLayout.LayoutParams cp = lp(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0);
        cp.topMargin = dp(14);
        card.setLayoutParams(cp);

        TextView title = text("MTU SETTINGS — تنظیم MTU", 17,
                Color.parseColor("#8FE3FF"), bold);
        title.setSingleLine(true);
        card.addView(title);
        TextView cur = text("MTU فعلی تونل: " + current
                + (ProxyVpnService.isRunning()
                        && ProxyVpnService.activeMtu != current
                        ? " (اتصال فعلی: " + ProxyVpnService.activeMtu
                                + " — تغییر بعد از وصل دوباره)"
                        : ""), 14, Color.WHITE, bold);
        cur.setPadding(0, dp(6), 0, dp(10));
        card.addView(cur);

        LinearLayout chips = row();
        for (int preset : TunLogic.MTU_PRESETS) {
            boolean sel = preset == current;
            Button chip = button(String.valueOf(preset),
                    sel ? Color.parseColor("#16A34A") : SAND,
                    Color.WHITE);
            chip.setTextSize(15);
            chip.setSingleLine(true);
            chip.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
            chip.setOnClickListener(v -> saveMtu(preset));
            chips.addView(chip, cell(48));
        }
        card.addView(chips);

        LinearLayout custom = row();
        custom.setPadding(0, dp(10), 0, 0);
        EditText input = new EditText(this);
        input.setHint("MTU دلخواه (576 تا 1500)");
        input.setHintTextColor(L_MUTED);
        input.setTextColor(Color.WHITE);
        input.setTextSize(15);
        input.setSingleLine(true);
        input.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        input.setInputType(InputType.TYPE_CLASS_NUMBER);
        input.setBackground(glass(16));
        input.setPadding(dp(14), dp(10), dp(14), dp(10));
        Button apply = button("اعمال", AMBER, Color.WHITE);
        apply.setTextSize(15);
        apply.setSingleLine(true);
        apply.setOnClickListener(v -> {
            int mtu = TunLogic.parseMtu(input.getText().toString());
            if (mtu < 0) {
                toast("MTU باید عددی بین 576 تا 1500 باشد");
                return;
            }
            saveMtu(mtu);
        });
        custom.addView(input, lp(0, dp(52), 1));
        custom.addView(apply, lp(dp(96), dp(52), 0));
        card.addView(custom);

        TextView note = text(
                "این MTU تونل VPN است، نه MTU شبکه خود گوشی. "
                + "پیش‌فرض 1400 است و تغییرش با اتصال بعدی اعمال می‌شود؛ "
                + "اتصال فعلی قطع نمی‌شود.",
                12, L_MUTED, regular);
        note.setPadding(0, dp(10), 0, 0);
        card.addView(note);
        return card;
    }

    private void buildSettings() {
        TextView h = text("تنظیمات", 19, Color.WHITE, bold);
        contentBox.addView(h);

        Button report = button("📋 کپی گزارش برای سازنده", AMBER, Color.WHITE);
        report.setOnClickListener(v -> copyReport());
        addFull(report);

        Button split = button("📱 برنامه‌های مستثنا از VPN ("
                + excludedApps().size() + ")", SAND, Color.WHITE);
        split.setOnClickListener(v -> splitAppsDialog());
        addFull(split);

        Button clear = button("🗑 پاک کردن همه کانفیگ‌ها", SAND, RED);
        clear.setOnClickListener(v -> new AlertDialog.Builder(this, glassDialogTheme())
                .setTitle("پاک کردن همه؟")
                .setMessage("همه کانفیگ‌ها و لینک اشتراک پاک می‌شوند.")
                .setPositiveButton("پاک کن", (d, w) -> {
                    items.clear(); selected = -1;
                    prefs().edit().remove("sub_url").apply();
                    saveItems(); buildUi();
                })
                .setNegativeButton("نه", null).show());
        addFull(clear);

        // v1.33 MTU SETTINGS (وحید's request): TUN MTU presets
        // + custom value, glass bold like the DFT page.
        contentBox.addView(mtuSettingsCard());

        TextView note = text("یادداشت صادقانه:\n"
                + "• حالت VPN: همه برنامه‌ها از کانفیگ انتخاب‌شده رد می‌شوند، جز برنامه‌های مستثنا. حالت پروکسی: VPN روشن نمی‌شود و فقط برنامه‌ای که پروکسی محلی SOCKS 127.0.0.1:10808 یا HTTP 127.0.0.1:10809 را قبول کند از آن رد می‌شود.\n"
                + "• هسته فقط Xray است (sing-box حذف شد). VLESS/VMess/Trojan/Shadowsocks و HTTP/HTTPS/SOCKS5/WireGuard با Xray اجرا می‌شوند.\n"
                + "• آزمایش TCP = اتصال TCP به سرور. تأخیر واقعی برای HTTP/SOCKS از داخل پروکسی است؛ برای بقیه فقط اتصال به سرور سنجیده می‌شود.\n"
                + "• DNS محلی گوشی است. QUIC در حالت VPN دراپ می‌شود تا برنامه‌ها TCP شوند.\n"
                + "• رمزها و لینک اشتراک در گزارش نمی‌آیند؛ خروجی کلیپ‌بورد کانفیگ کامل خودت است.\n"
                + "• DFT (نسخه ۱٫۳۱): لایه مقاوم‌سازی روی اتصال Xray است، سرور نیست و پیش‌فرض خاموش است.\n"
                + "• نسخه ۱٫۳۳ — روی گوشی تست نشده.", 13, MUTED, regular);
        note.setPadding(0, dp(14), 0, 0);
        contentBox.addView(note);
    }

    private void addFull(View v) {
        LinearLayout.LayoutParams p = lp(ViewGroup.LayoutParams.MATCH_PARENT,
                dp(52), 0);
        p.topMargin = dp(10);
        contentBox.addView(v, p);
    }

    // ------------------------------------------------------------ list

    private List<Integer> visibleIndexes() {
        List<Integer> out = new ArrayList<>();
        for (int i = 0; i < items.size(); i++) {
            ProxyItem it = items.get(i);
            if (filter.equals("alive") && it.pingMs <= 0) continue;
            if (filter.equals("fav") && !it.favorite) continue;
            if (!search.isEmpty()
                    && !(it.displayName() + it.host + it.typeLabel())
                            .toLowerCase(Locale.ROOT)
                            .contains(search.toLowerCase(Locale.ROOT))) continue;
            out.add(i);
        }
        return out;
    }

    /** Protocol section order on page 1. */
    private static final String[] PROTOCOL_ORDER = {
            "vless", "vmess", "trojan", "shadowsocks",
            "wireguard", "socks5", "https", "http"};

    private void renderList() {
        if (listBox == null) return;
        listBox.removeAllViews();
        int alive = 0;
        for (ProxyItem it : items) if (it.pingMs > 0) alive++;
        if (countText != null) {
            countText.setText(items.size() + " کانفیگ — اشتراک: "
                    + (prefs().getString("sub_url", "").isEmpty()
                            ? "ثبت نشده" : "ثبت شده"));
        }
        if (items.isEmpty()) {
            TextView empty = text("کانفیگی موجود نیست\nبرای دریافت کانفیگ، دکمهٔ + بالای صفحه را بزنید.",
                    14, L_MUTED, regular);
            empty.setGravity(Gravity.CENTER);
            empty.setPadding(dp(8), dp(18), dp(8), dp(18));
            listBox.addView(empty);
            return;
        }
        List<Integer> visible = visibleIndexes();
        if (visible.isEmpty()) {
            TextView empty = text("کانفیگی با این فیلتر/جستجو پیدا نشد.",
                    14, L_MUTED, regular);
            empty.setGravity(Gravity.CENTER);
            empty.setPadding(dp(8), dp(18), dp(8), dp(18));
            listBox.addView(empty);
            return;
        }
        // Flat simple list (v1.8); protocol shown on each row.
        for (int i = 0; i < visible.size(); i++) {
            if (i > 0) {
                View div = new View(this);
                div.setBackgroundColor(L_LINE);
                LinearLayout.LayoutParams dp2 = lp(
                        ViewGroup.LayoutParams.MATCH_PARENT, dp(1), 0);
                dp2.setMargins(dp(14), 0, dp(14), 0);
                listBox.addView(div, dp2);
            }
            listBox.addView(proxyCard(visible.get(i)));
        }
    }

    private View sectionHeader(String type, List<Integer> indexes) {
        int alive = 0;
        for (int idx : indexes) if (items.get(idx).pingMs > 0) alive++;
        boolean collapsed = collapsedSections.contains(type);
        LinearLayout head = row();
        head.setBackground(glass(16));
        head.setPadding(dp(14), dp(8), dp(14), dp(8));
        LinearLayout.LayoutParams hp = lp(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(48), 0);
        hp.topMargin = dp(14);
        head.setLayoutParams(hp);
        head.setTag("section:" + type);
        String label = items.get(indexes.get(0)).typeLabel();
        TextView title = text((collapsed ? "◀ " : "▼ ") + label,
                15, Color.WHITE, bold);
        title.setSingleLine(true);
        TextView count = text(indexes.size() + " کانفیگ"
                + (alive > 0 ? " — " + alive + " فعال" : ""),
                12, MUTED, regular);
        count.setSingleLine(true);
        head.addView(title, lp(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        head.addView(count);
        head.setOnClickListener(v -> {
            if (collapsedSections.contains(type)) {
                collapsedSections.remove(type);
            } else {
                collapsedSections.add(type);
            }
            prefs().edit().putStringSet("collapsed_sections",
                    new HashSet<>(collapsedSections)).apply();
            renderList();
        });
        return head;
    }

    /**
     * Tidy list row (original cream/navy/amber design, layout like
     * the reference screenshot): name right, host : port under it,
     * type/security in amber, ping in green, delete/edit/share
     * icon buttons. Selected row highlighted with amber edge.
     */
    private View proxyCard(int idx) {
        ProxyItem it = items.get(idx);
        boolean sel = idx == selected;
        LinearLayout outer = row();
        outer.setTag(idx);
        if (sel) outer.setBackground(glassSel(14));
        outer.setPadding(0, dp(10), 0, dp(10));
        outer.setOnClickListener(v -> {
            selected = idx; saveItems(); renderList(); updateStatus();
        });
        outer.setOnLongClickListener(v -> {
            new AlertDialog.Builder(this, glassDialogTheme())
                    .setTitle(it.displayName())
                    .setItems(new CharSequence[]{
                            "⭐ منتخب / حذف از منتخب", "✏️ ویرایش نام",
                            "📋 کپی کانفیگ", "⚡ آزمایش", "🗑 حذف"},
                            (d, w) -> {
                                if (w == 0) it.favorite = !it.favorite;
                                else if (w == 1) renameDialog(idx);
                                else if (w == 2) copyConfig(idx);
                                else if (w == 3) testOne(idx, true);
                                else deleteItem(idx);
                                saveItems(); renderList(); updateStatus();
                            }).show();
            return true;
        });
        // Selected accent bar at the right edge (first in RTL).
        View accent = new View(this);
        accent.setBackgroundColor(sel ? NEON : Color.TRANSPARENT);
        outer.addView(accent, lp(dp(4),
                ViewGroup.LayoutParams.MATCH_PARENT, 0));

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        col.setPadding(dp(12), 0, dp(12), 0);

        LinearLayout top = row();
        TextView name = text((it.favorite ? "⭐ " : "")
                + it.displayName(), 16, L_INK, bold);
        name.setSingleLine(true);
        name.setEllipsize(android.text.TextUtils.TruncateAt.END);
        top.addView(name, lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        top.addView(lightRowIcon("↗", v -> shareConfig(idx)));
        top.addView(lightRowIcon("✏️", v -> renameDialog(idx)));
        top.addView(lightRowIcon("🗑", v -> confirmDelete(idx)));
        col.addView(top, lp(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0));

        TextView addr = text(it.host + " : " + it.port, 13, L_MUTED, regular);
        addr.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        addr.setGravity(Gravity.END);
        addr.setSingleLine(true);
        addr.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
        addr.setPadding(0, dp(3), 0, 0);
        col.addView(addr);

        LinearLayout bottom = row();
        bottom.setPadding(0, dp(3), 0, 0);
        TextView type = text(it.typeSecurityLabel(), 13, L_ORANGE, bold);
        type.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        type.setSingleLine(true);
        String pingText = it.testing ? "پینگ واقعی: در حال آزمایش…"
                : it.pingMs > 0 ? "پینگ واقعی: " + it.pingMs + " میلی‌ثانیه"
                : it.pingMs == -2 ? "پینگ واقعی: نامعتبر"
                : "پینگ واقعی: —";
        if (it.speedMbps > 0) {
            pingText += String.format(Locale.US, "  •  %.1f Mbps",
                    it.speedMbps);
        }
        TextView ping = text(pingText, 13,
                it.pingMs > 0 ? L_GREEN : it.pingMs == -2 ? RED : L_MUTED,
                medium);
        ping.setSingleLine(true);
        ping.setEllipsize(android.text.TextUtils.TruncateAt.END);
        Button test = button("⚡", Color.TRANSPARENT, L_ACCENT);
        test.setBackground(glass(14));
        test.setTextSize(13);
        test.setSingleLine(true);
        test.setPadding(0, 0, 0, 0);
        test.setLayoutParams(lp(dp(40), dp(34), 0));
        test.setOnClickListener(v -> testOne(idx, true));
        // RTL: type at right, ping at left like the reference.
        bottom.addView(type);
        LinearLayout.LayoutParams pingLp = lp(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1);
        pingLp.setMargins(dp(8), 0, dp(8), 0);
        ping.setGravity(Gravity.START);
        bottom.addView(ping, pingLp);
        bottom.addView(test);
        col.addView(bottom, lp(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0));

        outer.addView(col, lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        outer.setLayoutParams(lp(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0));
        return outer;
    }

    private Button lightRowIcon(String label, View.OnClickListener click) {
        Button b = button(label, Color.TRANSPARENT, L_INK);
        b.setTextSize(15);
        b.setPadding(0, 0, 0, 0);
        LinearLayout.LayoutParams p = lp(dp(38), dp(38), 0);
        p.setMargins(dp(1), 0, dp(1), 0);
        b.setLayoutParams(p);
        b.setOnClickListener(click);
        return b;
    }

    private Button iconButton(String label, View.OnClickListener click) {
        Button b = button(label, Color.TRANSPARENT, Color.WHITE);
        b.setTextSize(15);
        b.setPadding(0, 0, 0, 0);
        LinearLayout.LayoutParams p = lp(dp(38), dp(38), 0);
        p.setMargins(dp(2), 0, dp(2), 0);
        b.setLayoutParams(p);
        b.setOnClickListener(click);
        return b;
    }

    private void renameDialog(int idx) {
        ProxyItem it = items.get(idx);
        EditText input = dialogInput("نام کانفیگ", false);
        input.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        input.setText(it.name);
        new AlertDialog.Builder(this, glassDialogTheme())
                .setTitle("✏️ ویرایش نام")
                .setView(input)
                .setPositiveButton("ذخیره", (d, w) -> {
                    it.name = input.getText().toString().trim();
                    saveItems(); renderList(); updateStatus();
                })
                .setNegativeButton("لغو", null).show();
    }

    private void copyConfig(int idx) {
        ClipboardManager cm = (ClipboardManager)
                getSystemService(Context.CLIPBOARD_SERVICE);
        cm.setPrimaryClip(ClipData.newPlainText("config",
                items.get(idx).exportLink()));
        toast("کانفیگ کپی شد");
    }

    private void shareConfig(int idx) {
        Intent send = new Intent(Intent.ACTION_SEND);
        send.setType("text/plain");
        send.putExtra(Intent.EXTRA_TEXT, items.get(idx).exportLink());
        startActivity(Intent.createChooser(send, "اشتراک کانفیگ"));
    }

    private void confirmDelete(int idx) {
        new AlertDialog.Builder(this, glassDialogTheme())
                .setTitle("حذف کانفیگ؟")
                .setMessage(items.get(idx).displayName())
                .setPositiveButton("حذف کن", (d, w) -> {
                    deleteItem(idx);
                    saveItems(); renderList(); updateStatus();
                })
                .setNegativeButton("نه", null).show();
    }

    private void deleteItem(int idx) {
        items.remove(idx);
        if (selected >= items.size()) selected = items.size() - 1;
    }

    private void refresh() {
        if (!settingsTab && !apnTab && !dftTab) { renderList(); updateStatus(); }
    }

    private void updateStatus() {
        if (statusTitle == null || settingsTab || apnTab || dftTab) return;
        boolean running = ProxyVpnService.isRunning();
        ProxyItem sel = selected >= 0 && selected < items.size()
                ? items.get(selected) : null;
        statusTitle.setText(running
                ? (ProxyVpnService.proxyMode
                        ? "پروکسی محلی فعال است." : "متصل است.")
                : sel == null ? "کانفیگی انتخاب نشده" : "آماده اتصال");
        statusSub.setText(running
                ? "برای بررسی اتصال ضربه بزنید."
                : sel == null ? "دکمهٔ + را بزنید"
                : sel.displayName() + " — " + sel.typeSecurityLabel()
                        + (proxyMode ? " | حالت پروکسی" : " | حالت VPN"));
        if (running) {
            long sec = Math.max(0, (System.currentTimeMillis()
                    - ProxyVpnService.startedAt) / 1000);
            trafficText.setText(String.format(Locale.US,
                    "%s   ⏱ %02d:%02d:%02d   ↓ %s   ↑ %s",
                    sel != null && sel.pingMs > 0
                            ? sel.pingMs + " ms" : "— ms",
                    sec / 3600, (sec % 3600) / 60, sec % 60,
                    bytesText(ProxyVpnService.totalDown.get()),
                    bytesText(ProxyVpnService.totalUp.get())));
        } else {
            trafficText.setText(ProxyVpnService.lastError != null
                    && !ProxyVpnService.lastError.isEmpty()
                    ? ProxyVpnService.lastError
                    : sel == null ? ""
                    : (sel.pingMs > 0 ? sel.pingMs + " ms"
                            : sel.pingMs == -2 ? "نامعتبر" : "— ms")
                            + "   " + sel.host + " : " + sel.port);
        }
        if (connectBtn != null) {
            connectBtn.setText(running ? "■" : "▶");
            connectBtn.setBackground(bg(L_ORANGE, 30));
            connectBtn.setTextColor(Color.WHITE);
        }
    }

    private static String bytesText(long b) {
        if (b < 1024) return b + " B";
        if (b < 1024 * 1024) return String.format(Locale.US, "%.0f KB", b / 1024.0);
        return String.format(Locale.US, "%.1f MB", b / 1048576.0);
    }

    // ------------------------------------------------------------ import

    private EditText dialogInput(String hint, boolean multi) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setTypeface(bold);
        e.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        e.setGravity(Gravity.START);
        if (multi) {
            e.setMinLines(5);
            e.setInputType(InputType.TYPE_CLASS_TEXT
                    | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        }
        return e;
    }

    private void pasteDialog() {
        EditText input = dialogInput(
                "vless://…\nvmess://…\ntrojan://…\nhttp://host:port\nsocks5://user:pass@host:port", true);
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (cm != null && cm.hasPrimaryClip()
                    && cm.getPrimaryClip().getItemCount() > 0) {
                CharSequence clip = cm.getPrimaryClip().getItemAt(0)
                        .coerceToText(this);
                if (clip != null && clip.toString().contains("://")) {
                    input.setText(clip.toString().trim());
                    input.setSelection(input.getText().length());
                }
            }
        } catch (Throwable ignored) { }
        new AlertDialog.Builder(this, glassDialogTheme())
                .setTitle("چسباندن لیست کانفیگ")
                .setView(input)
                .setPositiveButton("اضافه کن", (d, w) ->
                        addParsed(ProxyItem.parseAny(input.getText().toString()), false))
                .setNegativeButton("لغو", null).show();
    }

    private void wgDialog() {
        EditText input = dialogInput("[Interface]\nPrivateKey = …\n[Peer]\n…", true);
        new AlertDialog.Builder(this, glassDialogTheme())
                .setTitle("کانفیگ WireGuard")
                .setMessage("متن فایل .conf را بچسبان. کلید فقط داخل برنامه می‌ماند.")
                .setView(input)
                .setPositiveButton("اضافه کن", (d, w) ->
                        addParsed(ProxyItem.parseAny(input.getText().toString()), false))
                .setNegativeButton("لغو", null).show();
    }

    private void subscriptionDialog() {
        EditText input = dialogInput("https://…/sub/…", false);
        input.setText(prefs().getString("sub_url", ""));
        new AlertDialog.Builder(this, glassDialogTheme())
                .setTitle("لینک اشتراک (Subscription)")
                .setMessage("لینک را بده؛ لیست از آن گرفته می‌شود (متن ساده یا Base64). لینک فقط داخل برنامه می‌ماند.")
                .setView(input)
                .setPositiveButton("بگیر", (d, w) -> {
                    String url = input.getText().toString().trim();
                    if (!url.startsWith("http://") && !url.startsWith("https://")) {
                        toast("لینک باید با http یا https شروع شود");
                        return;
                    }
                    // A direct config link pasted here is imported
                    // as-is, not fetched as a subscription page.
                    ProxyItem.ParseResult direct = ProxyItem.parseAny(url);
                    if (!direct.items.isEmpty()) {
                        addParsed(direct, false);
                        return;
                    }
                    prefs().edit().putString("sub_url", url).apply();
                    fetchSubscription(url);
                })
                .setNegativeButton("لغو", null).show();
    }

    private void fetchSubscription(String url) {
        toast("در حال گرفتن اشتراک…");
        pool.execute(() -> {
            try {
                HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
                c.setConnectTimeout(15000);
                c.setReadTimeout(20000);
                c.setRequestProperty("User-Agent", "ProxyLand/1.3");
                int code = c.getResponseCode();
                if (code != 200) throw new Exception("HTTP " + code);
                StringBuilder sb = new StringBuilder();
                try (BufferedReader r = new BufferedReader(new InputStreamReader(
                        c.getInputStream(), StandardCharsets.UTF_8))) {
                    char[] buf = new char[8192];
                    int n;
                    while ((n = r.read(buf)) > 0) {
                        sb.append(buf, 0, n);
                        if (sb.length() > 2_000_000) break;
                    }
                }
                ProxyItem.ParseResult res = ProxyItem.parseAny(sb.toString());
                ui.post(() -> addParsed(res, true));
            } catch (Throwable e) {
                ui.post(() -> toast("اشتراک گرفته نشد: " + e.getMessage()));
            }
        });
    }

    /** replace=true for subscription refresh (keeps favorites/WG by key). */
    private void addParsed(ProxyItem.ParseResult res, boolean replace) {
        if (res.items.isEmpty()) {
            toast("کانفیگ قابل استفاده‌ای پیدا نشد"
                    + (res.skipped > 0 ? " (" + res.skipped + " مورد پشتیبانی نمی‌شود)" : ""));
            return;
        }
        if (replace) {
            // Keep manually added WireGuard + favorites state.
            List<ProxyItem> kept = new ArrayList<>();
            for (ProxyItem old : items) {
                if (old.type.equals("wireguard")) kept.add(old);
            }
            for (ProxyItem it : res.items) {
                for (ProxyItem old : items) {
                    if (old.key().equals(it.key())) {
                        it.favorite = old.favorite;
                        it.pingMs = old.pingMs;
                        it.speedMbps = old.speedMbps;
                    }
                }
            }
            items.clear();
            items.addAll(res.items);
            for (ProxyItem k : kept) {
                boolean exists = false;
                for (ProxyItem it : items) if (it.key().equals(k.key())) exists = true;
                if (!exists) items.add(k);
            }
            selected = items.isEmpty() ? -1 : 0;
        } else {
            int added = 0;
            int firstAdded = -1;
            for (ProxyItem it : res.items) {
                int existsAt = -1;
                for (int i = 0; i < items.size(); i++) {
                    if (items.get(i).key().equals(it.key())) existsAt = i;
                }
                if (existsAt < 0) {
                    items.add(it); added++;
                    if (firstAdded < 0) firstAdded = items.size() - 1;
                } else if (firstAdded < 0) {
                    firstAdded = existsAt;
                }
            }
            // Never let a filter/search/page hide a just-added config.
            filter = "all"; search = ""; apnTab = false; settingsTab = false;
            collapsedSections.clear();
            if (firstAdded >= 0) selected = firstAdded;
            toast(added > 0 ? added + " کانفیگ اضافه شد"
                    : "این کانفیگ از قبل هست و انتخاب شد"
                    + (res.skipped > 0 ? "، " + res.skipped + " مورد پشتیبانی نمی‌شود" : ""));
            saveItems(); buildUi();
            return;
        }
        toast(res.items.size() + " کانفیگ از اشتراک گرفته شد"
                + (res.skipped > 0 ? "، " + res.skipped + " مورد پشتیبانی نمی‌شود" : ""));
        saveItems(); buildUi();
    }

    // ------------------------------------------------------------ test

    /**
     * v1.29: real-delay ping of ONE server config, through that
     * config itself (Xray measureOutboundDelay to api.ip.sb/geoip,
     * the same site as the corner chip) — not a TCP connect to
     * the endpoint. Runs on a background thread; the UI never
     * blocks. Returns ms, or -2 when the server does not pass
     * real traffic. Connection logic untouched: the test config
     * is the connect outbound with no inbounds.
     */
    private volatile String lastServerPingError = "";

    private long realPingItem(ProxyItem it) {
        try {
            String address = pingDnsCache.get(it.host);
            if (address == null) {
                if (it.host.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) {
                    address = it.host; // IP literal: no DNS at all
                } else {
                    for (InetAddress a : InetAddress.getAllByName(it.host)) {
                        if (a.getAddress().length == 4) {
                            address = a.getHostAddress();
                            break;
                        }
                    }
                }
                if (address != null) pingDnsCache.put(it.host, address);
            }
            if (address == null) {
                lastServerPingError = "DNS سرور نشد";
                return -2;
            }
            String json;
            if (it.isXrayType()) {
                XrayLink.Parsed parsed = XrayLink.isStored(it.raw)
                        ? XrayLink.parseStored(it.raw)
                        : XrayLink.importInput(it.raw);
                Map<String, Object> outbound =
                        XrayLink.firstOutbound(parsed.fullJson);
                json = XrayConfig.buildTest(outbound, address);
            } else {
                json = XrayConfig.buildTestForItem(it, address);
            }
            if (!xrayEnvReady) {
                ProxyVpnService.ensureXrayEnv(this);
                xrayEnvReady = true;
            }
            long ms = Libv2ray.measureOutboundDelay(json,
                    "https://api.ip.sb/geoip");
            if (ms <= 0) {
                lastServerPingError = "پاسخ واقعی نیامد";
                return -2;
            }
            lastServerPingError = "";
            return ms;
        } catch (Throwable e) {
            // Masked: exception type only, never host/config.
            lastServerPingError = e.getClass().getSimpleName();
            return -2;
        }
    }

    private boolean renderQueued = false;

    /** Coalesce list rebuilds while many tests finish at once. */
    private void scheduleRender() {
        if (renderQueued) return;
        renderQueued = true;
        ui.postDelayed(() -> {
            renderQueued = false;
            renderList();
        }, 500);
    }

    private void testOne(int idx, boolean withSpeed) {
        if (ProxyVpnService.isRunning()) {
            // While connected, a test dial would chain through the
            // live tunnel and the number would lie. Disconnect
            // first; the corner chip tests the live connection.
            toast("برای پینگ واقعی سرورها اول اتصال را قطع کن");
            return;
        }
        if (idx < 0 || idx >= items.size()) return;
        ProxyItem it = items.get(idx);
        if (it.testing) return;
        it.testing = true;
        renderList();
        pingPool.execute(() -> {
            it.pingMs = realPingItem(it);
            if (withSpeed && it.pingMs > 0)
                it.speedMbps = ProxyClient.speedMbps(it);
            it.testing = false;
            ui.post(() -> { saveItems(); renderList(); });
        });
    }

    /** tcpOnly=true: TCPing endpoint; false: real-delay test. */
    private void testAll(boolean tcpOnly) {
        if (ProxyVpnService.isRunning()) {
            toast("برای پینگ واقعی سرورها اول اتصال را قطع کن");
            return;
        }
        if (items.isEmpty()) { toast("لیست خالیه"); return; }
        toast(tcpOnly ? "آزمایش تأخیر TCP شروع شد…"
                : "پینگ واقعی همه سرورها شروع شد…");
        // v1.30 crash fix: snapshot item REFERENCES, never indexes.
        // The old code captured idx and did items.get(idx) on a
        // pool thread; if the list shrank meanwhile (subscription
        // refresh / delete invalid), idx was out of bounds and the
        // app crashed (Index 87, length 71). A snapshot reference
        // stays valid even if the list changes; its result simply
        // lands on that item or on an orphan that is no longer
        // shown, never a crash.
        List<ProxyItem> snapshot = new ArrayList<>(items);
        java.util.concurrent.atomic.AtomicInteger remaining =
                new java.util.concurrent.atomic.AtomicInteger(0);
        for (ProxyItem it : snapshot) {
            if (it.testing) continue; // no duplicate work
            it.testing = true;
            remaining.incrementAndGet();
            pingPool.execute(() -> {
                try {
                    it.pingMs = tcpOnly ? ProxyClient.tcpPing(it)
                            : realPingItem(it);
                } catch (Throwable ignored) {
                    it.pingMs = -2;
                } finally {
                    it.testing = false;
                    if (remaining.decrementAndGet() == 0) {
                        ui.post(() -> { saveItems(); renderList(); });
                    } else {
                        ui.post(this::scheduleRender);
                    }
                }
            });
        }
        renderList();
    }

    // ------------------------------------------------------------ connect

    private void toggleConnect() {
      try {
        if (ProxyVpnService.isRunning()) {
            ProxyVpnService.stopService(this);
            ui.postDelayed(this::refresh, 400);
            return;
        }
        if (selected < 0 || selected >= items.size()) {
            toast("اول یه کانفیگ انتخاب کن");
            return;
        }
        if (proxyMode) {
            // Proxy mode: no TUN, no VPN permission needed.
            startEngine();
            return;
        }
        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            startActivityForResult(prepare, 42);
        } else {
            startEngine();
        }
      } catch (Throwable t) {
        App.recordCrash(this, Thread.currentThread(), t);
        toast("شروع نشد: " + t);
      }
    }

    @Override protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == 42 && res == RESULT_OK) startEngine();
        else if (req == 42) toast("اجازه VPN داده نشد");
    }

    private void startEngine() {
      try {
        if (selected < 0 || selected >= items.size()) {
            toast("اول یه کانفیگ انتخاب کن");
            return;
        }
        ProxyItem sel = items.get(selected);
        if (proxyMode) {
            ProxyVpnService.startProxy(this, sel);
            toast("حالت پروکسی: SOCKS ‏127.0.0.1:10808");
        } else {
            ProxyVpnService.startVpn(this, sel,
                    new ArrayList<>(excludedApps()));
            toast("در حال اتصال VPN…");
        }
        ui.postDelayed(this::refresh, 800);
      } catch (Throwable t) {
        App.recordCrash(this, Thread.currentThread(), t);
        toast("شروع نشد: " + t);
      }
    }

    // ------------------------------------------------------------ report

    private static String crashHead(String crash) {
        if (crash == null || crash.isEmpty()) return "—";
        String[] lines = crash.split("\n");
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < Math.min(lines.length, 6); i++) {
            if (i > 0) b.append("\n  ");
            b.append(lines[i]);
        }
        return b.toString();
    }

    // ------------------------------------------------------------ DFT v1.31

    /** Bottom nav (v1.31): خانه | سرورها | DFT | تنظیمات. */
    private View bottomNav(String selected) {
        LinearLayout nav = row();
        nav.setBackground(glass(0));
        nav.setPadding(dp(8), dp(6), dp(8), dp(8));
        String[][] items = {
                {"home", "خانه"}, {"servers", "سرورها"},
                {"dft", "DFT"}, {"settings", "تنظیمات"}};
        for (String[] it : items) {
            boolean sel = it[0].equals(selected);
            Button b = button(it[1], Color.TRANSPARENT,
                    sel ? Color.WHITE : L_MUTED);
            if (sel) b.setBackground(glassSel(24));
            b.setTextSize(15);
            b.setSingleLine(true);
            b.setPadding(dp(4), dp(8), dp(4), dp(8));
            final String key = it[0];
            b.setOnClickListener(v -> {
                settingsTab = key.equals("settings");
                dftTab = key.equals("dft");
                apnTab = false;
                buildUi();
            });
            nav.addView(b, cell(50));
        }
        return nav;
    }

    private DftLogic.Settings loadDftSettings() {
        java.util.Map<String, String> m = new java.util.HashMap<>();
        for (String k : DftLogic.KEYS) {
            String v = prefs().getString(k, null);
            if (v != null) m.put(k, v);
        }
        return DftLogic.Settings.fromMap(m);
    }

    private void persistDft() {
        SharedPreferences.Editor e = prefs().edit();
        for (java.util.Map.Entry<String, String> en
                : dftWork.toMap().entrySet())
            e.putString(en.getKey(), en.getValue());
        e.apply();
    }

    /** Setting edited: while DFT is active, apply immediately. */
    private void dftChanged() {
        if (dftWork.active) {
            persistDft();
            ProxyVpnService.refreshDft();
        }
        refreshDftUi();
    }

    private LinearLayout dftCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        card.setBackground(glass(24));
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        LinearLayout.LayoutParams p = lp(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0);
        p.topMargin = dp(12);
        card.setLayoutParams(p);
        return card;
    }

    private View dftSwitchRow(String label, boolean initial,
                              java.util.function.Consumer<Boolean> onChange) {
        LinearLayout r = row();
        r.setPadding(0, dp(6), 0, dp(6));
        TextView t = text(label, 16, Color.WHITE, bold);
        t.setSingleLine(true);
        Switch sw = new Switch(this);
        sw.setShowText(false);
        sw.setChecked(initial);
        // Standing rule: green = on, red = off.
        sw.setTrackTintList(new ColorStateList(
                new int[][]{{android.R.attr.state_checked}, {}},
                new int[]{Color.parseColor("#22C55E"),
                        Color.parseColor("#E5484D")}));
        sw.setThumbTintList(ColorStateList.valueOf(Color.WHITE));
        sw.setMinWidth(dp(56));
        sw.setMinimumWidth(dp(56));
        sw.setOnCheckedChangeListener((v, checked) -> {
            onChange.accept(checked);
            dftChanged();
        });
        r.addView(t, lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        r.addView(sw, lp(ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0));
        return r;
    }

    private void buildDftPage() {
        dftWork = loadDftSettings();
        // Header exactly like the approved preview.
        LinearLayout header = row();
        header.setPadding(dp(16), dp(14), dp(16), dp(2));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        TextView title = text("DFT", 30, Color.WHITE, bold);
        title.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        title.setGravity(Gravity.END);
        title.setSingleLine(true);
        TextView sub = text("لایه مقاوم‌سازی اتصال", 15,
                Color.parseColor("#8FE3FF"), bold);
        sub.setSingleLine(true);
        titles.addView(title);
        titles.addView(sub);
        dftPillText = text("", 14, Color.WHITE, bold);
        dftPillText.setSingleLine(true);
        dftPillText.setGravity(Gravity.CENTER);
        dftPillText.setPadding(dp(16), dp(8), dp(16), dp(8));
        header.addView(titles, lp(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        header.addView(dftPillText, lp(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0));
        root.addView(header, lp(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0));

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        mainScroll = scroll;
        contentBox = new LinearLayout(this);
        contentBox.setOrientation(LinearLayout.VERTICAL);
        contentBox.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        contentBox.setPadding(dp(14), dp(2), dp(14), dp(14));
        scroll.addView(contentBox, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(scroll, lp(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        root.addView(bottomNav("dft"),
                lp(ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT, 0));
        setContentView(root);

        // Status card
        LinearLayout status = dftCard();
        LinearLayout srow = row();
        TextView dot = text("●", 18, Color.parseColor("#3CEB96"), bold);
        dftStatusTitle = text("آماده تست", 19, Color.WHITE, bold);
        dftStatusTitle.setSingleLine(true);
        srow.addView(dot, lp(ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0));
        LinearLayout.LayoutParams stp = lp(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1);
        stp.setMargins(dp(8), 0, 0, 0);
        srow.addView(dftStatusTitle, stp);
        status.addView(srow);
        TextView ssub = text("روی اتصال Xray اعمال می‌شود", 13,
                L_MUTED, regular);
        ssub.setPadding(0, dp(4), 0, dp(8));
        status.addView(ssub);
        LinearLayout chips = row();
        dftChipTarget = dftChip();
        dftChipDns = dftChip();
        dftChipPing = dftChip();
        chips.addView(dftChipTarget, cell(36));
        chips.addView(dftChipDns, cell(36));
        chips.addView(dftChipPing, cell(36));
        status.addView(chips);
        dftResultText = text("هنوز تستی گرفته نشده.", 13, L_MUTED, regular);
        dftResultText.setPadding(0, dp(10), 0, 0);
        status.addView(dftResultText);
        dftCounterText = text("", 12, L_MUTED, regular);
        dftCounterText.setPadding(0, dp(4), 0, 0);
        status.addView(dftCounterText);
        contentBox.addView(status);

        // Settings card
        LinearLayout settings = dftCard();
        TextView st = text("تنظیمات DFT", 18,
                Color.parseColor("#8FE3FF"), bold);
        st.setSingleLine(true);
        st.setPadding(0, 0, 0, dp(6));
        settings.addView(st);
        settings.addView(dftSwitchRow("Use Host", dftWork.useHost,
                v -> dftWork.useHost = v));
        settings.addView(dftSwitchRow("IP دستی", dftWork.manualIp,
                v -> dftWork.manualIp = v));
        EditText target = new EditText(this);
        target.setText(dftWork.target);
        target.setTypeface(bold);
        target.setTextSize(16);
        target.setTextColor(Color.parseColor("#8FE3FF"));
        target.setHintTextColor(L_MUTED);
        target.setHint("nic.ir:443");
        target.setSingleLine(true);
        target.setGravity(Gravity.CENTER);
        target.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        target.setBackground(glass(18));
        target.setIncludeFontPadding(false);
        target.setPadding(dp(14), dp(10), dp(14), dp(10));
        target.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_VARIATION_URI);
        target.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s,
                    int a, int b, int c) {}
            @Override public void onTextChanged(CharSequence s,
                    int a, int b, int c) {
                dftWork.target = s.toString().trim();
                if (dftWork.active
                        && DftLogic.parseTarget(dftWork.target) != null) {
                    persistDft();
                    ProxyVpnService.refreshDft();
                }
                refreshDftUi();
            }
            @Override public void afterTextChanged(Editable s) {}
        });
        LinearLayout.LayoutParams tp = lp(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(52), 0);
        tp.topMargin = dp(4);
        tp.bottomMargin = dp(4);
        settings.addView(target, tp);
        settings.addView(dftSwitchRow("حالت UDP", dftWork.udp,
                v -> dftWork.udp = v));
        settings.addView(dftSwitchRow("حالت DoH", dftWork.doh,
                v -> dftWork.doh = v));
        settings.addView(dftSwitchRow("حالت HTTP", dftWork.http,
                v -> dftWork.http = v));
        contentBox.addView(settings);

        // DNS selection
        TextView dnsTitle = text("انتخاب DNS", 17,
                Color.parseColor("#8FE3FF"), bold);
        dnsTitle.setSingleLine(true);
        dnsTitle.setPadding(dp(4), dp(16), dp(4), 0);
        contentBox.addView(dnsTitle);
        TextView dnsCap = text(
                "پینگ کارت‌ها = زمان پاسخ پرسش واقعی DNS با UDP",
                12, L_MUTED, regular);
        dnsCap.setPadding(dp(4), dp(2), dp(4), dp(8));
        contentBox.addView(dnsCap);
        dftDnsList = new LinearLayout(this);
        dftDnsList.setOrientation(LinearLayout.VERTICAL);
        dftDnsRows.clear();
        dftDnsPingTexts.clear();
        dftDnsOrderSig = "";
        for (String provider : DftLogic.PROVIDERS)
            dftDnsList.addView(dftDnsRow(provider));
        contentBox.addView(dftDnsList);

        // Sliders card
        LinearLayout sliders = dftCard();
        sliders.addView(dftSliderRow("نیرو", dftWork.force, 25,
                v -> dftWork.force = v));
        sliders.addView(dftSliderRow("پالس", dftWork.pulse, 100,
                v -> dftWork.pulse = v));
        contentBox.addView(sliders);

        // Buttons: save/apply (right, orange) + test (left, blue)
        LinearLayout btns = row();
        btns.setPadding(0, dp(14), 0, 0);
        dftSaveBtn = button("ذخیره و اعمال",
                Color.parseColor("#FF7A1A"), Color.WHITE);
        dftSaveBtn.setTextSize(16);
        dftSaveBtn.setSingleLine(true);
        dftSaveBtn.setOnClickListener(v -> saveOrToggleDft());
        dftTestBtn = button("تست DFT", AMBER, Color.WHITE);
        dftTestBtn.setTextSize(16);
        dftTestBtn.setSingleLine(true);
        dftTestBtn.setOnClickListener(v -> runDftTest());
        btns.addView(dftSaveBtn, cell(58));
        btns.addView(dftTestBtn, cell(58));
        contentBox.addView(btns);

        TextView note = text(
                "DFT سرور نیست؛ لایه مقاوم‌سازی روی اتصال Xray است.",
                13, L_MUTED, regular);
        note.setGravity(Gravity.CENTER);
        note.setPadding(dp(8), dp(14), dp(8), 0);
        contentBox.addView(note);

        refreshDftUi();
        updateDftCounters();
    }

    private TextView dftChip() {
        TextView t = text("", 12, Color.WHITE, bold);
        t.setSingleLine(true);
        t.setGravity(Gravity.CENTER);
        t.setBackground(glass(18));
        t.setPadding(dp(6), dp(6), dp(6), dp(6));
        return t;
    }

    /** One selectable glass DNS row (v1.33): provider name +
     *  real measured UDP DNS ping, «— ms» until tested. */
    private LinearLayout dftDnsRow(String provider) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        card.setGravity(Gravity.CENTER_VERTICAL);
        card.setPadding(dp(16), dp(12), dp(16), dp(12));
        LinearLayout.LayoutParams cp = lp(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0);
        cp.setMargins(0, 0, 0, dp(8));
        card.setLayoutParams(cp);
        String label = DftLogic.providerLabel(provider)
                + (DftLogic.providerHasDoh(provider) ? "" : "  •  بدون DoH");
        TextView n = text(label, 16, Color.WHITE, bold);
        n.setSingleLine(true);
        TextView ping = text("— ms", 15,
                Color.parseColor("#FFB86B"), bold);
        ping.setSingleLine(true);
        ping.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        ping.setGravity(Gravity.END);
        card.addView(n, lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        card.addView(ping, lp(ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0));
        dftDnsRows.put(provider, card);
        dftDnsPingTexts.put(provider, ping);
        card.setOnClickListener(v -> {
            dftWork.provider = provider;
            dftChanged();
        });
        return card;
    }

    private View dftSliderRow(String label, int value, int max,
                              java.util.function.IntConsumer onChange) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        box.setPadding(0, dp(6), 0, dp(6));
        LinearLayout top = row();
        TextView t = text(label, 16, Color.WHITE, bold);
        t.setSingleLine(true);
        TextView val = text(String.valueOf(value), 17,
                Color.parseColor("#FF9A3D"), bold);
        val.setSingleLine(true);
        val.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        top.addView(t, lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        top.addView(val, lp(ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0));
        box.addView(top);
        SeekBar bar = new SeekBar(this);
        bar.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        bar.setMax(max - 1);
        bar.setProgress(Math.max(0, Math.min(max - 1, value - 1)));
        bar.setProgressTintList(ColorStateList.valueOf(
                Color.parseColor("#FF7A1A")));
        bar.setThumbTintList(ColorStateList.valueOf(
                Color.parseColor("#FF7A1A")));
        bar.setProgressBackgroundTintList(ColorStateList.valueOf(
                Color.argb(90, 120, 170, 230)));
        bar.setOnSeekBarChangeListener(
                new SeekBar.OnSeekBarChangeListener() {
            @Override public void onProgressChanged(SeekBar sb,
                    int progress, boolean fromUser) {
                int v = progress + 1;
                val.setText(String.valueOf(v));
                onChange.accept(v);
            }
            @Override public void onStartTrackingTouch(SeekBar sb) {}
            @Override public void onStopTrackingTouch(SeekBar sb) {
                dftChanged();
            }
        });
        box.addView(bar, lp(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, 0));
        return box;
    }

    private void refreshDftUi() {
        if (dftWork == null || dftStatusTitle == null) return;
        boolean active = dftWork.active;
        dftStatusTitle.setText(dftTestBusy ? "در حال تست…"
                : active ? (DftEngine.coverRunning()
                        ? "DFT فعال است" : "DFT روشن است")
                : "آماده تست");
        dftPillText.setText(active ? "فعال" : "خاموش");
        dftPillText.setBackground(bg(active
                ? Color.parseColor("#16A34A")
                : Color.parseColor("#E5484D"), 22));
        DftLogic.Target t = dftWork.effectiveTarget();
        dftChipTarget.setText("مقصد: " + (t == null ? "—" : t.toString()));
        dftChipDns.setText("DNS: "
                + DftLogic.providerLabel(dftWork.provider));
        Long selBox = dftPings.get(dftWork.provider);
        long selPing = selBox == null ? -1 : selBox;
        dftChipPing.setText("پینگ: "
                + (selPing >= 0 ? selPing + " ms" : "— ms"));
        refreshDftDnsRows();
        if (dftSaveBtn != null) {
            dftSaveBtn.setText(active
                    ? "DFT فعال است — خاموش کن" : "ذخیره و اعمال");
            dftSaveBtn.setBackground(bg(active
                    ? Color.parseColor("#E5484D")
                    : Color.parseColor("#FF7A1A"), 18));
        }
        if (dftTestBtn != null) {
            dftTestBtn.setText(dftTestBusy ? "در حال تست…" : "تست DFT");
            dftTestBtn.setAlpha(dftTestBusy ? 0.65f : 1f);
        }
    }

    /** Highlight selected row, show real pings, mark fastest,
     *  and sort rows fastest-first once measured (untested and
     *  failed rows keep list order at the bottom). */
    private void refreshDftDnsRows() {
        if (dftDnsList == null) return;
        String fastest = null;
        long best = Long.MAX_VALUE;
        for (String provider : DftLogic.PROVIDERS) {
            Long v = dftPings.get(provider);
            if (v != null && v >= 0 && v < best) {
                best = v; fastest = provider;
            }
        }
        for (String provider : DftLogic.PROVIDERS) {
            LinearLayout rowView = dftDnsRows.get(provider);
            TextView ping = dftDnsPingTexts.get(provider);
            if (rowView == null || ping == null) continue;
            boolean sel = provider.equals(dftWork.provider);
            rowView.setBackground(sel
                    ? bgStroke(Color.argb(200, 8, 70, 58),
                            Color.parseColor("#3CEB96"), 22)
                    : glass(22));
            Long v = dftPings.get(provider);
            String txt = (v != null && v >= 0) ? v + " ms" : "— ms";
            if (provider.equals(fastest)) txt = "⭐ " + txt;
            if (!txt.equals(ping.getText().toString()))
                ping.setText(txt);
            ping.setTextColor(provider.equals(fastest)
                    ? Color.parseColor("#3CEB96")
                    : Color.parseColor("#FFB86B"));
        }
        // Reorder only when measured pings actually changed.
        java.util.List<String> order =
                new java.util.ArrayList<>(
                        java.util.Arrays.asList(DftLogic.PROVIDERS));
        order.sort((a, b) -> {
            Long va = dftPings.get(a), vb = dftPings.get(b);
            long ka = (va != null && va >= 0) ? va : Long.MAX_VALUE;
            long kb = (vb != null && vb >= 0) ? vb : Long.MAX_VALUE;
            return Long.compare(ka, kb);
        });
        String sig = order.toString() + dftPings;
        if (!sig.equals(dftDnsOrderSig)) {
            dftDnsOrderSig = sig;
            dftDnsList.removeAllViews();
            for (String provider : order)
                dftDnsList.addView(dftDnsRows.get(provider));
        }
    }

    private void updateDftCounters() {
        if (dftCounterText == null || dftWork == null) return;
        if (!dftWork.active && !DftEngine.coverRunning()) {
            if (!dftCounterText.getText().toString().isEmpty())
                dftCounterText.setText("");
            return;
        }
        String s = "پوشش ارسال/موفق/ناموفق — UDP "
                + DftEngine.udpSent.get() + "/" + DftEngine.udpOk.get()
                + "/" + DftEngine.udpFail.get()
                + " | HTTP " + DftEngine.httpSent.get() + "/"
                + DftEngine.httpOk.get() + "/" + DftEngine.httpFail.get()
                + " | DoH " + DftEngine.dohSent.get() + "/"
                + DftEngine.dohOk.get() + "/" + DftEngine.dohFail.get()
                + (DftEngine.lastErrorType.isEmpty() ? ""
                        : "\nخطای DFT: " + DftEngine.lastErrorType);
        if (!s.equals(dftCounterText.getText().toString()))
            dftCounterText.setText(s);
        if (DftEngine.coverRunning() != dftCoverShown) {
            dftCoverShown = DftEngine.coverRunning();
            refreshDftUi();
        }
    }

    private boolean validDftTargetOrToast() {
        if (dftWork.manualIp
                && DftLogic.parseTarget(dftWork.target) == null) {
            toast("مقصد دستی درست نیست؛ مثل nic.ir:443 بنویس");
            if (dftResultText != null)
                dftResultText.setText(
                        "مقصد دستی نامعتبر است؛ ذخیره نشد.");
            return false;
        }
        return true;
    }

    private void saveOrToggleDft() {
        if (!validDftTargetOrToast()) return;
        dftWork.active = !dftWork.active;
        persistDft();
        ProxyVpnService.refreshDft();
        refreshDftUi();
        updateDftCounters();
        toast(dftWork.active
                ? (ProxyVpnService.isRunning()
                        ? "DFT فعال شد"
                        : "DFT روشن شد؛ با اتصال VPN/پروکسی شروع می‌شود")
                : "DFT خاموش شد");
    }

    private void runDftTest() {
        if (dftTestBusy) return;
        if (!validDftTargetOrToast()) return;
        dftTestBusy = true;
        if (dftResultText != null)
            dftResultText.setText("در حال تست واقعی…");
        refreshDftUi();
        final DftLogic.Settings snap = dftWork.copy();
        pool.execute(() -> {
            DftEngine.TestResult r = DftEngine.runTest(snap,
                    ProxyVpnService.dftBinder());
            ui.post(() -> {
                dftTestBusy = false;
                dftPings.clear();
                dftPings.putAll(r.pings);
                if (dftResultText != null)
                    dftResultText.setText(
                            String.join("\n", r.lines));
                refreshDftUi();
            });
        });
    }

    private void copyReport() {
        ProxyItem sel = selected >= 0 && selected < items.size()
                ? items.get(selected) : null;
        int alive = 0;
        for (ProxyItem it : items) if (it.pingMs > 0) alive++;
        String crash = prefs().getString("last_crash", "");
        String report = "گزارش پروکسی‌لند v1.33\n"
                + "گوشی: " + Build.MANUFACTURER + " " + Build.MODEL
                + " / اندروید " + Build.VERSION.RELEASE + "\n"
                + "وضعیت: " + (ProxyVpnService.isRunning()
                        ? (ProxyVpnService.proxyMode
                                ? "پروکسی محلی فعال" : "VPN متصل")
                        : "خاموش")
                + " | حالت انتخابی: " + (proxyMode ? "پروکسی" : "VPN")
                + " | کانفیگ‌ها: " + items.size() + " | فعال: " + alive
                + " | برنامه مستثنا: " + excludedApps().size() + "\n"
                + ProxyVpnService.engineDiag + "\n"
                + "انتخاب‌شده: " + (sel == null ? "—"
                        : sel.typeSecurityLabel() + " " + sel.host + ":" + sel.port
                        + " | پینگ: " + (sel.pingMs > 0 ? sel.pingMs + "ms" : "—")
                        + " | سرعت: " + (sel.speedMbps > 0
                                ? String.format(Locale.US, "%.1f Mbps", sel.speedMbps)
                                : "—")) + "\n"
                + "پینگ واقعی سرورها: api.ip.sb/geoip از داخل هر کانفیگ"
                + (lastServerPingError.isEmpty() ? ""
                        : " | آخرین خطا: " + lastServerPingError) + "\n"
                + ("مسیر Xray: DNS پرسش/پاسخ "
                                + ProxyVpnService.dnsQueries.get() + "/"
                                + ProxyVpnService.dnsAnswers.get()
                                + " (DNS محلی: "
                                + (ProxyVpnService.dnsUsed.isEmpty()
                                        ? "—" : ProxyVpnService.dnsUsed)
                                + ") | TCP به Xray تلاش/موفق/ناموفق "
                                + ProxyVpnService.socksTcpAttempt.get() + "/"
                                + ProxyVpnService.socksTcpOk.get() + "/"
                                + ProxyVpnService.socksTcpFail.get()
                                + " | حجم ↑ "
                                + bytesText(ProxyVpnService.totalUp.get())
                                + " ↓ "
                                + bytesText(ProxyVpnService.totalDown.get())
                                + " | SOCKS ↑"
                                + bytesText(ProxyVpnService.socksUp.get())
                                + " ↓"
                                + bytesText(ProxyVpnService.socksDown.get())
                                + " | سرورمستقیم ↑"
                                + bytesText(ProxyVpnService.directUp.get())
                                + " ↓"
                                + bytesText(ProxyVpnService.directDown.get())
                                + " | بازفرست "
                                + ProxyVpnService.retransmits.get()
                                + (ProxyVpnService.configShape.isEmpty()
                                        ? "" : " | شکل کانفیگ: "
                                                + ProxyVpnService.configShape)
                                + (ProxyVpnService.lastSocksError.isEmpty()
                                        ? "" : " | خطای SOCKS: "
                                                + ProxyVpnService
                                                        .lastSocksError)
                                + "\n")
                + (ProxyVpnService.xrayLog.isEmpty() ? ""
                        : "لاگ Xray: " + ProxyVpnService.xrayLog + "\n")
                + "پینگ واقعی: " + realPingLabel + "\n"
                + "MTU تونل: " + storedMtu()
                + (ProxyVpnService.isRunning()
                        ? " | MTU اتصال فعلی: "
                                + ProxyVpnService.activeMtu : "")
                + "\n"
                + DftLogic.reportLines(loadDftSettings(),
                        DftEngine.udpSent.get(), DftEngine.udpOk.get(),
                        DftEngine.udpFail.get(),
                        DftEngine.httpSent.get(), DftEngine.httpOk.get(),
                        DftEngine.httpFail.get(),
                        DftEngine.dohSent.get(), DftEngine.dohOk.get(),
                        DftEngine.dohFail.get(),
                        DftEngine.lastErrorType) + "\n"
                + "اشتراک: " + (prefs().getString("sub_url", "").isEmpty() ? "نه" : "بله")
                + "\n"
                + "دلیل خطا: " + (ProxyVpnService.lastError == null
                        || ProxyVpnService.lastError.isEmpty()
                        ? "—" : ProxyVpnService.lastError) + "\n"
                + "مرحله موتور: " + prefs().getString("engine_stage", "—")
                + " | اوج فلو TCP/UDP: " + ProxyVpnService.peakTcp
                + "/" + ProxyVpnService.peakUdp + "\n"
                + "آخرین کرش: " + crashHead(crash);
        ClipboardManager cm = (ClipboardManager)
                getSystemService(Context.CLIPBOARD_SERVICE);
        cm.setPrimaryClip(ClipData.newPlainText("report", report));
        toast("گزارش کپی شد");
    }
}
