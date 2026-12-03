package dev.karlitos.localreceive;

import android.content.Context;
import android.util.Log;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.MulticastSocket;
import java.net.NetworkInterface;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;

import javax.net.ssl.HttpsURLConnection;

/**
 * LocalSend discovery via UDP multicast: announces this device and answers
 * announcements of others (HTTP(S) /register first, UDP as fallback).
 */
final class Discovery {

    private static final String TAG = "LocalReceive";
    /** Receive timeout; afterwards the group is re-joined and the device announced again. */
    private static final int REANNOUNCE_MS = 120_000;

    private final Context ctx;
    private final ExecutorService replies = Executors.newSingleThreadExecutor();
    private volatile boolean running;
    private volatile MulticastSocket socket;

    Discovery(Context ctx) {
        this.ctx = ctx;
    }

    void start() {
        running = true;
        new Thread(this::loop, "localsend-discovery").start();
    }

    void stop() {
        running = false;
        MulticastSocket s = socket;
        if (s != null) {
            s.close();
        }
        replies.shutdownNow();
    }

    @SuppressWarnings("deprecation")
    private void loop() {
        while (running) {
            try (MulticastSocket s = new MulticastSocket(null)) {
                s.setReuseAddress(true);
                s.bind(new InetSocketAddress(Config.PORT));
                NetworkInterface wlan = NetworkInterface.getByName("wlan0");
                if (wlan != null) {
                    s.setNetworkInterface(wlan);
                }
                InetAddress group = InetAddress.getByName(Config.MULTICAST_GROUP);
                s.joinGroup(group);
                s.setSoTimeout(REANNOUNCE_MS);
                socket = s;

                sendUdp(s, group, true);
                byte[] buf = new byte[64 * 1024];
                while (running) {
                    DatagramPacket packet = new DatagramPacket(buf, buf.length);
                    try {
                        s.receive(packet);
                    } catch (SocketTimeoutException timeout) {
                        break; // re-join and announce again
                    }
                    handlePacket(s, group, packet);
                }
            } catch (IOException e) {
                if (running) {
                    Log.w(TAG, "Multicast error, restarting in 5 s", e);
                    LocalSendServer.sleepQuietly(5000);
                }
            }
        }
    }

    private void handlePacket(MulticastSocket s, InetAddress group, DatagramPacket packet) {
        JSONObject msg;
        try {
            msg = new JSONObject(new String(packet.getData(), packet.getOffset(), packet.getLength(),
                    StandardCharsets.UTF_8));
        } catch (JSONException e) {
            return;
        }
        if (Config.fingerprint(ctx).equals(msg.optString("fingerprint"))) {
            return; // our own announcement
        }
        // "announcement" is the field name of protocol v1
        if (!msg.optBoolean("announce", false) && !msg.optBoolean("announcement", false)) {
            return;
        }
        String ip = packet.getAddress().getHostAddress();
        int port = msg.optInt("port", Config.PORT);
        String protocol = "http".equals(msg.optString("protocol")) ? "http" : "https";
        Log.i(TAG, "Announcement from " + msg.optString("alias") + " (" + ip + ")");
        try {
            replies.execute(() -> {
                if (!register(protocol, ip, port)) {
                    try {
                        sendUdp(s, group, false);
                    } catch (IOException e) {
                        Log.w(TAG, "UDP reply failed", e);
                    }
                }
            });
        } catch (RejectedExecutionException ignored) {
            // service is shutting down
        }
    }

    private void sendUdp(MulticastSocket s, InetAddress group, boolean announce) throws IOException {
        byte[] data = Config.info(ctx, announce).toString().getBytes(StandardCharsets.UTF_8);
        s.send(new DatagramPacket(data, data.length, group, Config.PORT));
    }

    /** Reply via POST /register. HTTPS peers require a client certificate, which we present. */
    private boolean register(String protocol, String ip, int port) {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(protocol + "://" + ip + ":" + port + "/api/localsend/v2/register");
            conn = (HttpURLConnection) url.openConnection();
            if (conn instanceof HttpsURLConnection) {
                HttpsURLConnection https = (HttpsURLConnection) conn;
                https.setSSLSocketFactory(TlsIdentity.clientFactory(ctx));
                https.setHostnameVerifier((host, session) -> true); // self-signed peers have no hostname
            }
            conn.setConnectTimeout(3000);
            conn.setReadTimeout(3000);
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            byte[] body = Config.info(ctx, null).toString().getBytes(StandardCharsets.UTF_8);
            conn.setFixedLengthStreamingMode(body.length);
            try (OutputStream out = conn.getOutputStream()) {
                out.write(body);
            }
            int code = conn.getResponseCode();
            if (code != 200) {
                Log.i(TAG, "Register at " + ip + " answered " + code);
            }
            return code == 200;
        } catch (IOException | GeneralSecurityException e) {
            Log.i(TAG, "Register at " + ip + " failed: " + e);
            return false;
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }
}
