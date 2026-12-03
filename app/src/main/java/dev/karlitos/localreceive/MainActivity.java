package dev.karlitos.localreceive;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.Collections;

/** Simple settings screen (name, folder, PIN, videos); starts the receiver service. */
public class MainActivity extends Activity {

    private TextView status;
    private EditText alias;
    private EditText folder;
    private EditText pin;
    private CheckBox videos;
    private CheckBox keepAwake;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 48, 48, 48);
        // Keep the initial focus off the text fields, so the keyboard does not pop up on start.
        root.setFocusable(true);
        root.setFocusableInTouchMode(true);

        status = new TextView(this);
        status.setTextSize(20);
        root.addView(status);

        root.addView(label(R.string.label_alias));
        alias = field(Config.alias(this), InputType.TYPE_CLASS_TEXT);
        root.addView(alias);

        root.addView(label(R.string.label_folder));
        folder = field(Config.folder(this), InputType.TYPE_CLASS_TEXT);
        root.addView(folder);

        root.addView(label(R.string.label_pin));
        pin = field(Config.pin(this), InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        root.addView(pin);

        videos = new CheckBox(this);
        videos.setText(R.string.label_videos);
        videos.setChecked(Config.acceptVideos(this));
        videos.setPadding(0, 32, 0, 16);
        root.addView(videos);

        keepAwake = new CheckBox(this);
        keepAwake.setText(R.string.label_keep_awake);
        keepAwake.setChecked(Config.keepAwake(this));
        keepAwake.setPadding(0, 16, 0, 0);
        root.addView(keepAwake);
        TextView keepAwakeHint = new TextView(this);
        keepAwakeHint.setText(R.string.hint_keep_awake);
        keepAwakeHint.setPadding(0, 0, 0, 32);
        root.addView(keepAwakeHint);

        Button save = new Button(this);
        save.setText(R.string.button_save);
        save.setOnClickListener(v -> save());
        root.addView(save);

        ScrollView scroll = new ScrollView(this);
        scroll.addView(root);
        setContentView(scroll);
        root.requestFocus();

        requestStoragePermission();
        ReceiverService.start(this);
        updateStatus();
    }

    private TextView label(int textRes) {
        TextView t = new TextView(this);
        t.setText(textRes);
        t.setPadding(0, 32, 0, 0);
        return t;
    }

    private EditText field(String value, int inputType) {
        EditText e = new EditText(this);
        e.setText(value);
        e.setSingleLine(true);
        e.setInputType(inputType);
        return e;
    }

    private void save() {
        String a = alias.getText().toString().trim();
        String f = folder.getText().toString().trim();
        if (a.isEmpty() || f.isEmpty()) {
            Toast.makeText(this, R.string.toast_empty, Toast.LENGTH_SHORT).show();
            return;
        }
        Config.save(this, a, f, pin.getText().toString().trim(), videos.isChecked(), keepAwake.isChecked());
        stopService(new Intent(this, ReceiverService.class));
        ReceiverService.start(this);
        updateStatus();
        Toast.makeText(this, R.string.toast_saved, Toast.LENGTH_SHORT).show();
    }

    private void updateStatus() {
        final String head = getString(R.string.status_running, Config.alias(this)) + "\n"
                + getString(R.string.status_address, wifiIp(), Config.PORT) + "\n";
        status.setText(head + getString(R.string.status_tls_pending));
        // The certificate may be generated on first start (takes a moment), so not on the UI thread.
        new Thread(() -> {
            final boolean https = Config.https(getApplicationContext());
            runOnUiThread(() -> status.setText(head
                    + getString(https ? R.string.status_tls_on : R.string.status_tls_off)));
        }).start();
    }

    private void requestStoragePermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M
                && checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{
                    Manifest.permission.WRITE_EXTERNAL_STORAGE,
                    Manifest.permission.READ_EXTERNAL_STORAGE}, 1);
        }
    }

    private String wifiIp() {
        try {
            NetworkInterface wlan = NetworkInterface.getByName("wlan0");
            if (wlan != null) {
                for (InetAddress addr : Collections.list(wlan.getInetAddresses())) {
                    if (addr instanceof Inet4Address) {
                        return addr.getHostAddress();
                    }
                }
            }
        } catch (Exception ignored) {
            // no address available
        }
        return getString(R.string.status_no_wifi);
    }
}
