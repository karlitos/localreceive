package dev.karlitos.localreceive;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Environment;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.util.UUID;

/** Stored settings and the LocalSend device info. */
final class Config {

    static final int PORT = 53317;
    static final String MULTICAST_GROUP = "224.0.0.167";
    static final String PROTOCOL_VERSION = "2.1";

    private static final String PREFS = "config";
    private static final String KEY_ALIAS = "alias";
    private static final String KEY_FOLDER = "folder";
    private static final String KEY_PIN = "pin";
    private static final String KEY_VIDEOS = "accept_videos";
    private static final String KEY_KEEP_AWAKE = "keep_awake";
    private static final String KEY_FALLBACK_FINGERPRINT = "fingerprint";

    private Config() {
    }

    private static SharedPreferences prefs(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    static String alias(Context ctx) {
        return prefs(ctx).getString(KEY_ALIAS, ctx.getString(R.string.default_alias));
    }

    static String folder(Context ctx) {
        String def = new File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_PICTURES), "Frame")
                .getAbsolutePath();
        return prefs(ctx).getString(KEY_FOLDER, def);
    }

    /** Empty string = no PIN required. */
    static String pin(Context ctx) {
        return prefs(ctx).getString(KEY_PIN, "");
    }

    static boolean acceptVideos(Context ctx) {
        return prefs(ctx).getBoolean(KEY_VIDEOS, false);
    }

    /**
     * Keep the Wi-Fi radio in high-performance mode and the CPU awake. Needed on many old
     * devices to stay reachable with the screen off; costs battery, so it can be disabled.
     */
    static boolean keepAwake(Context ctx) {
        return prefs(ctx).getBoolean(KEY_KEEP_AWAKE, true);
    }

    static void save(Context ctx, String alias, String folder, String pin, boolean acceptVideos,
                     boolean keepAwake) {
        prefs(ctx).edit()
                .putString(KEY_ALIAS, alias)
                .putString(KEY_FOLDER, folder)
                .putString(KEY_PIN, pin)
                .putBoolean(KEY_VIDEOS, acceptVideos)
                .putBoolean(KEY_KEEP_AWAKE, keepAwake)
                .apply();
    }

    /** True if HTTPS is available (certificate could be created or loaded). */
    static boolean https(Context ctx) {
        return TlsIdentity.getOrNull(ctx) != null;
    }

    /** Certificate hash in HTTPS mode, otherwise a stored random value (as the protocol specifies). */
    static String fingerprint(Context ctx) {
        TlsIdentity tls = TlsIdentity.getOrNull(ctx);
        return tls != null ? tls.fingerprint : fallbackFingerprint(ctx);
    }

    private static synchronized String fallbackFingerprint(Context ctx) {
        String fp = prefs(ctx).getString(KEY_FALLBACK_FINGERPRINT, null);
        if (fp == null) {
            fp = UUID.randomUUID().toString().replace("-", "");
            prefs(ctx).edit().putString(KEY_FALLBACK_FINGERPRINT, fp).apply();
        }
        return fp;
    }

    /** Device info for register/info/announce. announce == null omits the field. */
    static JSONObject info(Context ctx, Boolean announce) {
        JSONObject o = new JSONObject();
        try {
            o.put("alias", alias(ctx));
            o.put("version", PROTOCOL_VERSION);
            o.put("deviceModel", Build.MODEL);
            o.put("deviceType", "server");
            o.put("fingerprint", fingerprint(ctx));
            o.put("port", PORT);
            o.put("protocol", https(ctx) ? "https" : "http");
            o.put("download", false);
            if (announce != null) {
                o.put("announce", announce.booleanValue());
            }
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
        return o;
    }
}
