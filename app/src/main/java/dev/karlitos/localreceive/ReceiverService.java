package dev.karlitos.localreceive;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;

/**
 * Long-running foreground service: holds a high-performance Wi-Fi lock, a multicast lock
 * and a partial CPU wake lock, and runs the LocalSend receiver (server + discovery).
 */
@SuppressWarnings("deprecation")
public class ReceiverService extends Service {

    private static final String CHANNEL_ID = "receiver";
    private static final int NOTIFICATION_ID = 1;
    private static final String LOCK_TAG = "LocalReceive";

    private WifiManager.WifiLock wifiLock;
    private WifiManager.MulticastLock multicastLock;
    private PowerManager.WakeLock wakeLock;
    private LocalSendServer server;
    private Discovery discovery;

    static void start(Context ctx) {
        Intent service = new Intent(ctx, ReceiverService.class);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            ctx.startForegroundService(service);
        } else {
            ctx.startService(service);
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        WifiManager wifi = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        wifiLock = wifi.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, LOCK_TAG);
        wifiLock.setReferenceCounted(false);
        multicastLock = wifi.createMulticastLock(LOCK_TAG);
        multicastLock.setReferenceCounted(false);
        PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, LOCK_TAG + ":cpu");
        wakeLock.setReferenceCounted(false);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        startForeground(NOTIFICATION_ID, buildNotification());
        // Discovery needs multicast, so this lock is always held.
        if (!multicastLock.isHeld()) {
            multicastLock.acquire();
        }
        if (Config.keepAwake(this)) {
            if (!wifiLock.isHeld()) {
                wifiLock.acquire();
            }
            if (!wakeLock.isHeld()) {
                wakeLock.acquire();
            }
        } else {
            if (wifiLock.isHeld()) {
                wifiLock.release();
            }
            if (wakeLock.isHeld()) {
                wakeLock.release();
            }
        }
        if (server == null) {
            server = new LocalSendServer(getApplicationContext());
            server.start();
        }
        if (discovery == null) {
            discovery = new Discovery(getApplicationContext());
            discovery.start();
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        if (discovery != null) {
            discovery.stop();
            discovery = null;
        }
        if (server != null) {
            server.stop();
            server = null;
        }
        if (wakeLock.isHeld()) {
            wakeLock.release();
        }
        if (multicastLock.isHeld()) {
            multicastLock.release();
        }
        if (wifiLock.isHeld()) {
            wifiLock.release();
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private Notification buildNotification() {
        Notification.Builder builder;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager nm = getSystemService(NotificationManager.class);
            nm.createNotificationChannel(new NotificationChannel(
                    CHANNEL_ID, getString(R.string.notification_channel), NotificationManager.IMPORTANCE_MIN));
            builder = new Notification.Builder(this, CHANNEL_ID);
        } else {
            builder = new Notification.Builder(this).setPriority(Notification.PRIORITY_MIN);
        }
        return builder
                .setSmallIcon(R.drawable.ic_stat_receive)
                .setContentTitle(getString(R.string.notification_title, Config.alias(this)))
                .setContentText(getString(R.string.notification_text, Config.folder(this)))
                .setOngoing(true)
                .build();
    }
}
