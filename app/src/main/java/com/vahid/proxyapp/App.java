package com.vahid.proxyapp;

import android.app.Application;
import android.content.Context;
import android.content.SharedPreferences;
import java.io.File;
import java.io.FileOutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

public class App extends Application {
    /** Scrub long hex/base64 tokens (secrets) from crash text. */
    public static String scrub(String s) {
        if (s == null) return "";
        return s.replaceAll("[0-9a-fA-F]{32,}", "<hidden>")
                .replaceAll("[A-Za-z0-9_\\-]{40,}", "<hidden>");
    }

    public static void recordCrash(Context ctx, Thread t, Throwable e) {
        try {
            StringWriter sw = new StringWriter();
            e.printStackTrace(new PrintWriter(sw));
            String when = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss",
                    Locale.US).format(new Date());
            String s = scrub("v1.6 " + when + " thread="
                    + (t == null ? "?" : t.getName()) + "\n" + sw);
            if (s.length() > 4000) s = s.substring(0, 4000);
            SharedPreferences p = ctx.getSharedPreferences(
                    "proxyapp", MODE_PRIVATE);
            p.edit().putString("last_crash", s)
                    .putBoolean("crash_unseen", true).commit();
            // File copy survives even if prefs write is lost.
            File f = new File(ctx.getFilesDir(), "last_crash.txt");
            try (FileOutputStream out = new FileOutputStream(f)) {
                out.write(s.getBytes("UTF-8"));
                out.getFD().sync();
            }
        } catch (Throwable ignored) {}
    }

    @Override protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        final Thread.UncaughtExceptionHandler prev =
                Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler((t, e) -> {
            recordCrash(this, t, e);
            if (prev != null) prev.uncaughtException(t, e);
        });
    }
}
