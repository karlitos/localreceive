package dev.karlitos.localreceive;

import android.content.Context;
import android.media.MediaScannerConnection;
import android.os.ParcelFileDescriptor;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructTimeval;
import android.util.Log;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;

import javax.net.ssl.SSLSocket;

/**
 * Minimal server for the receiving side of the LocalSend upload API (protocol v2).
 * Serves HTTPS and plain HTTP on the same port: the first byte of a connection
 * decides (0x16 = TLS handshake).
 */
final class LocalSendServer {

    private static final String TAG = "LocalReceive";
    private static final String API = "/api/localsend/v2/";
    private static final int MAX_JSON_BYTES = 8 * 1024 * 1024;
    private static final int MAX_LINE_BYTES = 8 * 1024;
    private static final int SOCKET_TIMEOUT_MS = 60_000;
    private static final long SESSION_IDLE_MS = 30L * 60L * 1000L;
    private static final int MAX_PIN_FAILURES = 5;
    private static final long PIN_WINDOW_MS = 5L * 60L * 1000L;

    private static final String[] IMAGE_EXT = {
            ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".heic", ".heif"};
    private static final String[] VIDEO_EXT = {
            ".mp4", ".m4v", ".mov", ".3gp", ".mkv", ".webm"};

    private final Context ctx;
    private final ExecutorService pool = Executors.newFixedThreadPool(8);
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final Map<String, long[]> pinFailures = new HashMap<>();
    private final SecureRandom random = new SecureRandom();

    private volatile boolean running;
    private volatile ServerSocket serverSocket;

    LocalSendServer(Context ctx) {
        this.ctx = ctx;
    }

    void start() {
        running = true;
        new Thread(this::acceptLoop, "localsend-http").start();
    }

    void stop() {
        running = false;
        ServerSocket ss = serverSocket;
        if (ss != null) {
            try {
                ss.close();
            } catch (IOException ignored) {
                // shutting down anyway
            }
        }
        pool.shutdownNow();
    }

    private void acceptLoop() {
        while (running) {
            try (ServerSocket ss = new ServerSocket()) {
                ss.setReuseAddress(true);
                ss.bind(new InetSocketAddress(Config.PORT));
                serverSocket = ss;
                Log.i(TAG, "Listening on port " + Config.PORT);
                while (running) {
                    Socket socket = ss.accept();
                    try {
                        pool.execute(() -> handle(socket));
                    } catch (RejectedExecutionException e) {
                        socket.close();
                    }
                }
            } catch (IOException e) {
                if (running) {
                    Log.w(TAG, "Server error, restarting in 5 s", e);
                    sleepQuietly(5000);
                }
            }
        }
    }

    // ---------------------------------------------------------------- connection handling

    private void handle(Socket raw) {
        String ip = raw.getInetAddress().getHostAddress();
        ParcelFileDescriptor peekFd = null;
        try (Socket rawSocket = raw) {
            rawSocket.setSoTimeout(SOCKET_TIMEOUT_MS);
            Socket socket = rawSocket;
            peekFd = ParcelFileDescriptor.fromSocket(rawSocket);
            if (peekFirstByte(peekFd) == 0x16) {
                TlsIdentity tls = TlsIdentity.getOrNull(ctx);
                if (tls == null) {
                    return; // TLS requested but unavailable
                }
                SSLSocket ssl = (SSLSocket) tls.serverSocketFactory.createSocket(
                        rawSocket, ip, rawSocket.getPort(), true);
                ssl.setUseClientMode(false);
                ssl.startHandshake();
                socket = ssl;
            }
            try {
                process(socket, ip);
            } finally {
                if (socket != rawSocket) {
                    socket.close();
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Request from " + ip + " failed: " + e);
        } finally {
            // Must happen AFTER the socket is closed: up to Android 9, fromSocket() wraps the socket's
            // own descriptor instead of a dup, so closing it earlier closes the socket (EBADF).
            // After the socket is closed, the shared descriptor is invalid and this is a no-op;
            // on newer versions it closes the dup.
            if (peekFd != null) {
                try {
                    peekFd.close();
                } catch (IOException ignored) {
                    // nothing left to clean up
                }
            }
        }
    }

    /**
     * Reads the first byte without consuming it, so the TLS layer still sees the full ClientHello.
     * Java sockets cannot peek, hence recv(MSG_PEEK) on the file descriptor.
     */
    private static int peekFirstByte(ParcelFileDescriptor pfd) throws IOException {
        if (pfd == null) {
            return -1;
        }
        try {
            Os.setsockoptTimeval(pfd.getFileDescriptor(), OsConstants.SOL_SOCKET, OsConstants.SO_RCVTIMEO,
                    StructTimeval.fromMillis(SOCKET_TIMEOUT_MS));
            byte[] b = new byte[1];
            int n = Os.recvfrom(pfd.getFileDescriptor(), b, 0, 1, OsConstants.MSG_PEEK, null);
            return n == 1 ? b[0] & 0xff : -1;
        } catch (ErrnoException e) {
            throw new IOException("peek failed", e);
        }
    }

    private void process(Socket socket, String ip) throws IOException {
        InputStream in = new BufferedInputStream(socket.getInputStream());
        OutputStream out = socket.getOutputStream();

        String requestLine = readLine(in);
        if (requestLine == null) {
            return;
        }
        String[] parts = requestLine.split(" ");
        if (parts.length < 2) {
            respond(out, 400, null);
            return;
        }
        String method = parts[0];
        String target = parts[1];

        Map<String, String> headers = new HashMap<>();
        String line;
        while ((line = readLine(in)) != null && !line.isEmpty()) {
            int idx = line.indexOf(':');
            if (idx > 0) {
                headers.put(line.substring(0, idx).trim().toLowerCase(Locale.ROOT), line.substring(idx + 1).trim());
            }
        }
        InputStream body = bodyStream(in, headers);

        String path = target;
        Map<String, String> query = new HashMap<>();
        int q = target.indexOf('?');
        if (q >= 0) {
            path = target.substring(0, q);
            query = parseQuery(target.substring(q + 1));
        }

        if (path.equals(API + "register") || path.equals(API + "info")) {
            drain(body);
            respond(out, 200, Config.info(ctx, null).toString());
        } else if (path.equals(API + "prepare-upload") && method.equals("POST")) {
            handlePrepare(body, query.get("pin"), ip, out);
        } else if (path.equals(API + "upload") && method.equals("POST")) {
            handleUpload(query, ip, body, out);
        } else if (path.equals(API + "cancel") && method.equals("POST")) {
            String sid = query.get("sessionId");
            if (sid != null) {
                sessions.remove(sid);
            }
            respond(out, 200, null);
        } else {
            respond(out, 404, null);
        }
    }

    // ---------------------------------------------------------------- API

    private void handlePrepare(InputStream body, String pin, String ip, OutputStream out) throws IOException {
        String json = readAll(body);
        int pinStatus = checkPin(ip, pin);
        if (pinStatus != 200) {
            respond(out, pinStatus, null);
            return;
        }
        JSONObject files;
        try {
            files = new JSONObject(json).getJSONObject("files");
        } catch (JSONException e) {
            respond(out, 400, null);
            return;
        }
        cleanupSessions();
        Session session = new Session(newToken(), ip);
        JSONObject tokens = new JSONObject();
        try {
            Iterator<String> keys = files.keys();
            while (keys.hasNext()) {
                String id = keys.next();
                JSONObject f = files.getJSONObject(id);
                String name = f.optString("fileName", id);
                String type = f.optString("fileType", "");
                if (!isAccepted(type, name)) {
                    Log.i(TAG, "Skipped (not accepted): " + name + " [" + type + "]");
                    continue;
                }
                String sha = f.isNull("sha256") ? null : f.optString("sha256", null);
                FileEntry entry = new FileEntry(newToken(), name, sha);
                session.files.put(id, entry);
                tokens.put(id, entry.token);
            }
        } catch (JSONException e) {
            respond(out, 400, null);
            return;
        }
        if (session.files.isEmpty()) {
            // Empty request: finished. Only unaccepted file types: rejected.
            respond(out, files.length() == 0 ? 204 : 403, null);
            return;
        }
        sessions.put(session.id, session);
        JSONObject resp = new JSONObject();
        try {
            resp.put("sessionId", session.id);
            resp.put("files", tokens);
        } catch (JSONException e) {
            respond(out, 500, null);
            return;
        }
        Log.i(TAG, "Session " + session.id + " from " + ip + ": " + session.files.size() + " file(s)");
        respond(out, 200, resp.toString());
    }

    private void handleUpload(Map<String, String> query, String ip, InputStream body, OutputStream out)
            throws IOException {
        String sid = query.get("sessionId");
        String fid = query.get("fileId");
        String token = query.get("token");
        if (sid == null || fid == null || token == null) {
            respond(out, 400, null);
            return;
        }
        Session session = sessions.get(sid);
        FileEntry entry = session == null ? null : session.files.get(fid);
        if (entry == null || !entry.token.equals(token) || !session.ip.equals(ip)) {
            respond(out, 403, null);
            return;
        }
        session.touch();

        File dir = new File(Config.folder(ctx));
        if (!dir.isDirectory() && !dir.mkdirs()) {
            Log.w(TAG, "Cannot create target folder: " + dir);
            respond(out, 500, null);
            return;
        }

        File part = new File(dir, "." + entry.token + ".part");
        MessageDigest md = sha256();
        try (OutputStream fo = new BufferedOutputStream(new FileOutputStream(part))) {
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = body.read(buf)) != -1) {
                fo.write(buf, 0, n);
                md.update(buf, 0, n);
            }
        } catch (IOException e) {
            deleteQuietly(part);
            throw e;
        }

        if (entry.sha256 != null && !entry.sha256.isEmpty() && !entry.sha256.equalsIgnoreCase(hex(md.digest()))) {
            deleteQuietly(part);
            respond(out, 422, null);
            return;
        }

        File target = uniqueFile(dir, sanitize(entry.fileName, fid));
        if (!part.renameTo(target)) {
            deleteQuietly(part);
            respond(out, 500, null);
            return;
        }
        entry.done = true;
        MediaScannerConnection.scanFile(ctx, new String[]{target.getAbsolutePath()}, null, null);
        Log.i(TAG, "Saved: " + target);
        if (session.allDone()) {
            sessions.remove(sid);
        }
        respond(out, 200, null);
    }

    /** 200 = ok, 401 = PIN required / wrong, 429 = too many wrong attempts from this IP. */
    private int checkPin(String ip, String given) {
        String expected = Config.pin(ctx);
        if (expected.isEmpty()) {
            return 200;
        }
        synchronized (pinFailures) {
            long now = System.currentTimeMillis();
            long[] failures = pinFailures.get(ip); // {count, windowStart}
            if (failures != null && now - failures[1] > PIN_WINDOW_MS) {
                pinFailures.remove(ip);
                failures = null;
            }
            if (failures != null && failures[0] >= MAX_PIN_FAILURES) {
                return 429;
            }
            if (given != null && MessageDigest.isEqual(
                    given.getBytes(StandardCharsets.UTF_8), expected.getBytes(StandardCharsets.UTF_8))) {
                pinFailures.remove(ip);
                return 200;
            }
            if (given != null) { // the first request without PIN is not a failed attempt
                if (failures == null) {
                    failures = new long[]{0, now};
                    pinFailures.put(ip, failures);
                }
                failures[0]++;
                Log.i(TAG, "Wrong PIN from " + ip + " (" + failures[0] + ")");
            }
            return 401;
        }
    }

    // ---------------------------------------------------------------- sessions

    private static final class FileEntry {
        final String token;
        final String fileName;
        final String sha256;
        volatile boolean done;

        FileEntry(String token, String fileName, String sha256) {
            this.token = token;
            this.fileName = fileName;
            this.sha256 = sha256;
        }
    }

    private static final class Session {
        final String id;
        final String ip;
        final Map<String, FileEntry> files = new ConcurrentHashMap<>();
        volatile long lastActivity = System.currentTimeMillis();

        Session(String id, String ip) {
            this.id = id;
            this.ip = ip;
        }

        void touch() {
            lastActivity = System.currentTimeMillis();
        }

        boolean allDone() {
            for (FileEntry e : files.values()) {
                if (!e.done) {
                    return false;
                }
            }
            return true;
        }
    }

    private void cleanupSessions() {
        long now = System.currentTimeMillis();
        Iterator<Map.Entry<String, Session>> it = sessions.entrySet().iterator();
        while (it.hasNext()) {
            if (now - it.next().getValue().lastActivity > SESSION_IDLE_MS) {
                it.remove();
            }
        }
    }

    private String newToken() {
        byte[] b = new byte[16];
        random.nextBytes(b);
        return hex(b);
    }

    // ---------------------------------------------------------------- files

    private boolean isAccepted(String type, String name) {
        String t = type == null ? "" : type.toLowerCase(Locale.ROOT);
        String n = name.toLowerCase(Locale.ROOT);
        if (t.startsWith("image/") || endsWithAny(n, IMAGE_EXT)) {
            return true;
        }
        return Config.acceptVideos(ctx) && (t.startsWith("video/") || endsWithAny(n, VIDEO_EXT));
    }

    private static boolean endsWithAny(String name, String[] suffixes) {
        for (String s : suffixes) {
            if (name.endsWith(s)) {
                return true;
            }
        }
        return false;
    }

    /** Keep only the file name (no paths), replace problematic characters. */
    private static String sanitize(String name, String fallback) {
        String n = name == null ? "" : name;
        int slash = Math.max(n.lastIndexOf('/'), n.lastIndexOf('\\'));
        if (slash >= 0) {
            n = n.substring(slash + 1);
        }
        n = n.replaceAll("[:*?\"<>|\\x00-\\x1f]", "_").trim();
        while (n.startsWith(".")) {
            n = n.substring(1);
        }
        return n.isEmpty() ? fallback : n;
    }

    private static File uniqueFile(File dir, String name) {
        File f = new File(dir, name);
        if (!f.exists()) {
            return f;
        }
        int dot = name.lastIndexOf('.');
        String base = dot > 0 ? name.substring(0, dot) : name;
        String ext = dot > 0 ? name.substring(dot) : "";
        for (int i = 1; ; i++) {
            f = new File(dir, base + "_" + i + ext);
            if (!f.exists()) {
                return f;
            }
        }
    }

    private static void deleteQuietly(File f) {
        if (f.exists() && !f.delete()) {
            Log.w(TAG, "Could not delete " + f);
        }
    }

    // ---------------------------------------------------------------- HTTP helpers

    private static void respond(OutputStream out, int code, String body) throws IOException {
        byte[] b = body == null ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        StringBuilder h = new StringBuilder("HTTP/1.1 ").append(code).append(' ').append(reason(code)).append("\r\n");
        if (body != null) {
            h.append("Content-Type: application/json\r\n");
        }
        h.append("Content-Length: ").append(b.length).append("\r\nConnection: close\r\n\r\n");
        out.write(h.toString().getBytes(StandardCharsets.US_ASCII));
        out.write(b);
        out.flush();
    }

    private static String reason(int code) {
        switch (code) {
            case 200: return "OK";
            case 204: return "No Content";
            case 400: return "Bad Request";
            case 401: return "Unauthorized";
            case 403: return "Forbidden";
            case 404: return "Not Found";
            case 422: return "Unprocessable Entity";
            case 429: return "Too Many Requests";
            default: return "Internal Server Error";
        }
    }

    /** Reads one line (ASCII, without CR/LF). Null if the stream ends before the first byte. */
    static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int c;
        while ((c = in.read()) != -1) {
            if (c == '\n') {
                break;
            }
            if (c != '\r') {
                buf.write(c);
            }
            if (buf.size() > MAX_LINE_BYTES) {
                throw new IOException("Line too long");
            }
        }
        if (c == -1 && buf.size() == 0) {
            return null;
        }
        return new String(buf.toByteArray(), StandardCharsets.US_ASCII);
    }

    private static InputStream bodyStream(InputStream in, Map<String, String> headers) {
        String te = headers.get("transfer-encoding");
        if (te != null && te.toLowerCase(Locale.ROOT).contains("chunked")) {
            return new ChunkedInputStream(in);
        }
        String cl = headers.get("content-length");
        if (cl != null) {
            try {
                return new LimitedInputStream(in, Long.parseLong(cl.trim()));
            } catch (NumberFormatException ignored) {
                // treat as empty body
            }
        }
        return new ByteArrayInputStream(new byte[0]);
    }

    private static String readAll(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] b = new byte[8192];
        int n;
        while ((n = in.read(b)) != -1) {
            buf.write(b, 0, n);
            if (buf.size() > MAX_JSON_BYTES) {
                throw new IOException("Body too large");
            }
        }
        return new String(buf.toByteArray(), StandardCharsets.UTF_8);
    }

    private static void drain(InputStream in) throws IOException {
        byte[] b = new byte[8192];
        long total = 0;
        int n;
        while ((n = in.read(b)) != -1) {
            total += n;
            if (total > MAX_JSON_BYTES) {
                throw new IOException("Body too large");
            }
        }
    }

    private static Map<String, String> parseQuery(String q) {
        Map<String, String> map = new HashMap<>();
        for (String pair : q.split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            try {
                map.put(URLDecoder.decode(pair.substring(0, eq), "UTF-8"),
                        URLDecoder.decode(pair.substring(eq + 1), "UTF-8"));
            } catch (IOException | IllegalArgumentException ignored) {
                // ignore malformed parameter
            }
        }
        return map;
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static String hex(byte[] bytes) {
        char[] digits = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            out[i * 2] = digits[(bytes[i] >> 4) & 0xf];
            out[i * 2 + 1] = digits[bytes[i] & 0xf];
        }
        return new String(out);
    }

    static void sleepQuietly(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    // ---------------------------------------------------------------- body streams

    /** Reads at most {@code remaining} bytes. */
    private static final class LimitedInputStream extends InputStream {
        private final InputStream in;
        private long remaining;

        LimitedInputStream(InputStream in, long length) {
            this.in = in;
            this.remaining = length;
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) == -1 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (remaining <= 0) {
                return -1;
            }
            int n = in.read(b, off, (int) Math.min(len, remaining));
            if (n == -1) {
                throw new EOFException("Body shorter than Content-Length");
            }
            remaining -= n;
            return n;
        }
    }

    /** Decodes HTTP/1.1 "Transfer-Encoding: chunked". */
    private static final class ChunkedInputStream extends InputStream {
        private final InputStream in;
        private long remaining;
        private boolean started;
        private boolean eof;

        ChunkedInputStream(InputStream in) {
            this.in = in;
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) == -1 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (eof) {
                return -1;
            }
            if (remaining == 0 && !nextChunk()) {
                return -1;
            }
            int n = in.read(b, off, (int) Math.min(len, remaining));
            if (n == -1) {
                throw new EOFException("Incomplete chunk");
            }
            remaining -= n;
            return n;
        }

        private boolean nextChunk() throws IOException {
            if (started) {
                readLine(in); // CRLF after the chunk data
            }
            started = true;
            String line = readLine(in);
            if (line == null) {
                throw new EOFException("Missing chunk size");
            }
            int semi = line.indexOf(';');
            if (semi >= 0) {
                line = line.substring(0, semi);
            }
            try {
                remaining = Long.parseLong(line.trim(), 16);
            } catch (NumberFormatException e) {
                throw new IOException("Invalid chunk size: " + line, e);
            }
            if (remaining == 0) {
                String trailer;
                while ((trailer = readLine(in)) != null && !trailer.isEmpty()) {
                    // ignore trailers
                }
                eof = true;
                return false;
            }
            return true;
        }
    }
}
