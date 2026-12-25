package a.a;

import android.app.Activity;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Bundle;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Zero-UI Launcher Stub for AURA.
 * Reads the target abstract socket name from Manifest meta-data ("s"),
 * sends strictly `{"op":"open_gui"}` to `aurad`, and finishes immediately.
 */
public final class A extends Activity {
    private static final String META_SOCKET_KEY = "s";
    private static final String OPEN_GUI_FRAME =
            "{\"protocol_version\":1,\"request_id\":1,\"payload\":{\"op\":\"open_gui\"}}";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        final String socketName = resolveTargetSocket();
        if (socketName != null && !socketName.isEmpty()) {
            new Thread(() -> sendOpenGuiSignal(socketName), "a-t").start();
        }
        finish();
        overridePendingTransition(0, 0);
    }

    private String resolveTargetSocket() {
        PackageManager pm = getPackageManager();
        if (pm == null) {
            return null;
        }
        try {
            ActivityInfo ai = pm.getActivityInfo(getComponentName(), PackageManager.GET_META_DATA);
            if (ai != null && ai.metaData != null) {
                String v = ai.metaData.getString(META_SOCKET_KEY);
                if (v != null && !v.isEmpty()) {
                    return stripAt(v);
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            ApplicationInfo appInfo = pm.getApplicationInfo(getPackageName(), PackageManager.GET_META_DATA);
            if (appInfo != null && appInfo.metaData != null) {
                String v = appInfo.metaData.getString(META_SOCKET_KEY);
                if (v != null && !v.isEmpty()) {
                    return stripAt(v);
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static String stripAt(String raw) {
        String s = raw.trim();
        return s.startsWith("@") ? s.substring(1) : s;
    }

    private static void sendOpenGuiSignal(String socketName) {
        try {
            sendOpenGuiTo(new LocalSocketAddress(socketName, LocalSocketAddress.Namespace.ABSTRACT));
        } catch (Throwable ignored) {
        }
    }

    private static void sendOpenGuiTo(LocalSocketAddress address) throws IOException {
        try (LocalSocket socket = new LocalSocket(LocalSocket.SOCKET_STREAM)) {
            socket.connect(address);
            socket.setSoTimeout(1500);

            byte[] body = OPEN_GUI_FRAME.getBytes(StandardCharsets.UTF_8);
            int len = body.length;
            byte[] header = new byte[] {
                (byte) ((len >>> 24) & 0xFF),
                (byte) ((len >>> 16) & 0xFF),
                (byte) ((len >>> 8) & 0xFF),
                (byte) (len & 0xFF)
            };

            OutputStream out = socket.getOutputStream();
            out.write(header);
            out.write(body);
            out.flush();

            InputStream in = socket.getInputStream();
            byte[] respHeader = new byte[4];
            int read = in.read(respHeader);
            if (read == 4) {
                int respLen = ((respHeader[0] & 0xFF) << 24)
                        | ((respHeader[1] & 0xFF) << 16)
                        | ((respHeader[2] & 0xFF) << 8)
                        | (respHeader[3] & 0xFF);
                if (respLen > 0 && respLen <= 65536) {
                    byte[] drain = new byte[respLen];
                    int total = 0;
                    while (total < respLen) {
                        int n = in.read(drain, total, respLen - total);
                        if (n < 0) break;
                        total += n;
                    }
                }
            }
        }
    }
}
