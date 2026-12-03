package dev.karlitos.localreceive;

import android.content.Context;
import android.util.Log;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Locale;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509KeyManager;
import javax.net.ssl.X509TrustManager;

/**
 * Per-installation TLS identity, compatible with LocalSend: a self-signed RSA-2048
 * X.509 v3 certificate. Its SHA-256 hash (uppercase hex) is the device fingerprint.
 * Generated on first use and kept in the app's private storage.
 */
final class TlsIdentity {

    private static final String TAG = "LocalReceive";
    private static final String ALIAS = "localreceive";
    private static final String KEY_FILE = "tls_key.pk8";
    private static final String CERT_FILE = "tls_cert.der";

    /** Fixed validity, independent of the device clock (offline tablets drift). */
    private static final String NOT_BEFORE = "200101000000Z";
    private static final String NOT_AFTER = "491231235959Z";

    private static final byte[] OID_SHA256_WITH_RSA = {
            0x06, 0x09, 0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x01, 0x0B};
    private static final byte[] OID_COMMON_NAME = {0x06, 0x03, 0x55, 0x04, 0x03};

    /**
     * LocalSend peers use self-signed certificates, so there is no chain to validate.
     * The identity of a peer is its certificate fingerprint, which the phone checks on its side.
     */
    private static final TrustManager TRUST_ALL = new X509TrustManager() {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
            // self-signed LocalSend peer
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
            // self-signed LocalSend peer
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    };

    private static TlsIdentity instance;
    private static boolean failed;

    final String fingerprint;
    final SSLSocketFactory serverSocketFactory;
    final SSLSocketFactory clientSocketFactory;

    private TlsIdentity(PrivateKey key, X509Certificate cert, byte[] certDer) throws GeneralSecurityException {
        KeyManager[] keyManagers = {new FixedKeyManager(key, cert)};
        SSLContext server = SSLContext.getInstance("TLS");
        server.init(keyManagers, null, new SecureRandom());
        // The client side presents our certificate: LocalSend servers require a client certificate.
        SSLContext client = SSLContext.getInstance("TLS");
        client.init(keyManagers, new TrustManager[]{TRUST_ALL}, new SecureRandom());
        serverSocketFactory = server.getSocketFactory();
        clientSocketFactory = client.getSocketFactory();
        fingerprint = hexUpper(MessageDigest.getInstance("SHA-256").digest(certDer));
    }

    /** Returns the identity, creating it on first call. Null if TLS is unavailable (HTTP-only mode). */
    static synchronized TlsIdentity getOrNull(Context ctx) {
        if (instance == null && !failed) {
            try {
                instance = loadOrCreate(ctx.getApplicationContext());
                Log.i(TAG, "TLS identity ready, fingerprint " + instance.fingerprint);
            } catch (GeneralSecurityException | IOException | RuntimeException e) {
                failed = true;
                Log.e(TAG, "TLS unavailable, falling back to HTTP only", e);
            }
        }
        return instance;
    }

    /** Socket factory for outgoing HTTPS requests to LocalSend peers. */
    static SSLSocketFactory clientFactory(Context ctx) throws GeneralSecurityException {
        TlsIdentity tls = getOrNull(ctx);
        if (tls != null) {
            return tls.clientSocketFactory;
        }
        SSLContext plain = SSLContext.getInstance("TLS");
        plain.init(null, new TrustManager[]{TRUST_ALL}, new SecureRandom());
        return plain.getSocketFactory();
    }

    private static TlsIdentity loadOrCreate(Context ctx) throws GeneralSecurityException, IOException {
        File keyFile = new File(ctx.getFilesDir(), KEY_FILE);
        File certFile = new File(ctx.getFilesDir(), CERT_FILE);
        byte[] keyDer;
        byte[] certDer;
        if (keyFile.isFile() && certFile.isFile()) {
            keyDer = readFile(keyFile);
            certDer = readFile(certFile);
        } else {
            Log.i(TAG, "Generating TLS certificate (one-time)");
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048, new SecureRandom());
            KeyPair pair = generator.generateKeyPair();
            certDer = selfSignedCertificate(pair);
            keyDer = pair.getPrivate().getEncoded(); // PKCS#8
            writeFile(keyFile, keyDer);
            writeFile(certFile, certDer);
        }
        PrivateKey key = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(keyDer));
        X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(certDer));
        return new TlsIdentity(key, cert, certDer);
    }

    // ---------------------------------------------------------------- X.509 (DER)

    /** Minimal self-signed X.509 v3 certificate: CN=LocalReceive, sha256WithRSAEncryption. */
    static byte[] selfSignedCertificate(KeyPair pair) throws GeneralSecurityException {
        byte[] algorithm = seq(OID_SHA256_WITH_RSA, new byte[]{0x05, 0x00});
        byte[] name = seq(tlv(0x31, seq(OID_COMMON_NAME,
                tlv(0x0C, "LocalReceive".getBytes(StandardCharsets.UTF_8)))));
        byte[] validity = seq(
                tlv(0x17, NOT_BEFORE.getBytes(StandardCharsets.US_ASCII)),
                tlv(0x17, NOT_AFTER.getBytes(StandardCharsets.US_ASCII)));
        BigInteger serial = new BigInteger(63, new SecureRandom()).add(BigInteger.ONE);
        byte[] tbs = seq(
                tlv(0xA0, tlv(0x02, new byte[]{0x02})), // version v3
                tlv(0x02, serial.toByteArray()),
                algorithm,
                name,
                validity,
                name,
                pair.getPublic().getEncoded()); // SubjectPublicKeyInfo

        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(pair.getPrivate());
        signer.update(tbs);
        byte[] signature = signer.sign();
        byte[] bitString = new byte[signature.length + 1]; // leading 0 = no unused bits
        System.arraycopy(signature, 0, bitString, 1, signature.length);
        return seq(tbs, algorithm, tlv(0x03, bitString));
    }

    private static byte[] seq(byte[]... parts) {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        for (byte[] p : parts) {
            all.write(p, 0, p.length);
        }
        return tlv(0x30, all.toByteArray());
    }

    private static byte[] tlv(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        int len = content.length;
        if (len < 0x80) {
            out.write(len);
        } else if (len < 0x100) {
            out.write(0x81);
            out.write(len);
        } else if (len < 0x10000) {
            out.write(0x82);
            out.write(len >> 8);
            out.write(len & 0xff);
        } else {
            out.write(0x83);
            out.write(len >> 16);
            out.write((len >> 8) & 0xff);
            out.write(len & 0xff);
        }
        out.write(content, 0, content.length);
        return out.toByteArray();
    }

    static String hexUpper(byte[] bytes) {
        char[] digits = "0123456789ABCDEF".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            out[i * 2] = digits[(bytes[i] >> 4) & 0xf];
            out[i * 2 + 1] = digits[bytes[i] & 0xf];
        }
        return new String(out);
    }

    // ---------------------------------------------------------------- files

    private static byte[] readFile(File f) throws IOException {
        try (InputStream in = new FileInputStream(f)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        }
    }

    private static void writeFile(File f, byte[] data) throws IOException {
        File tmp = new File(f.getParentFile(), f.getName() + ".tmp");
        try (OutputStream out = new FileOutputStream(tmp)) {
            out.write(data);
        }
        if (!tmp.renameTo(f)) {
            throw new IOException("Could not write " + f);
        }
    }

    // ---------------------------------------------------------------- key manager

    /**
     * Always offers our single RSA key. Ignores the issuer list on purpose: LocalSend
     * servers request client certificates with their own self-signed cert as "issuer",
     * which a standard key manager would treat as "no matching certificate".
     */
    private static final class FixedKeyManager implements X509KeyManager {
        private final PrivateKey key;
        private final X509Certificate[] chain;

        FixedKeyManager(PrivateKey key, X509Certificate cert) {
            this.key = key;
            this.chain = new X509Certificate[]{cert};
        }

        private static boolean isRsa(String keyType) {
            return keyType != null && keyType.toUpperCase(Locale.ROOT).contains("RSA");
        }

        @Override
        public String[] getClientAliases(String keyType, Principal[] issuers) {
            return isRsa(keyType) ? new String[]{ALIAS} : null;
        }

        @Override
        public String chooseClientAlias(String[] keyTypes, Principal[] issuers, Socket socket) {
            if (keyTypes == null) {
                return ALIAS;
            }
            for (String type : keyTypes) {
                if (isRsa(type)) {
                    return ALIAS;
                }
            }
            return null;
        }

        @Override
        public String[] getServerAliases(String keyType, Principal[] issuers) {
            return isRsa(keyType) ? new String[]{ALIAS} : null;
        }

        @Override
        public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
            return isRsa(keyType) ? ALIAS : null;
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            return ALIAS.equals(alias) ? chain.clone() : null;
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            return ALIAS.equals(alias) ? key : null;
        }
    }
}
