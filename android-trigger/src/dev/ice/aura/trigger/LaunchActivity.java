package dev.ice.aura.trigger;

import android.app.Activity;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Bundle;
import android.util.Log;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Zero-UI Launcher Stub for AURA.
 * Sends strictly `{"op":"open_gui"}` to `aurad` (abstract socket first, then `/data/adb/aura/aurad.sock`)
 * and finishes immediately.
 */
public final class LaunchActivity extends Activity {
    private static final String TAG = "AuraTrigger";
    private static final String TRIGGER_ABSTRACT_SOCKET = "dev.ice.aura.trigger";
    private static final String SOCKET_PATH = "/data/adb/aura/aurad.sock";
    private static final String OPEN_GUI_FRAME =
            "{\"protocol_version\":1,\"request_id\":1,\"payload\":{\"op\":\"open_gui\"}}";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        new Thread(LaunchActivity::sendOpenGuiSignal, "aura-trigger").start();
        finish();
        overridePendingTransition(0, 0);
    }

    private static void sendOpenGuiSignal() {
        try {
            sendOpenGuiTo(new LocalSocketAddress(
                    TRIGGER_ABSTRACT_SOCKET, LocalSocketAddress.Namespace.ABSTRACT));
            return;
        } catch (IOException firstErr) {
            Log.w(TAG, "Abstract socket connect failed, trying filesystem socket: " + firstErr.getMessage());
        }

        try {
            sendOpenGuiTo(new LocalSocketAddress(
                    SOCKET_PATH, LocalSocketAddress.Namespace.FILESYSTEM));
        } catch (Throwable fallbackErr) {
            Log.w(TAG, "Filesystem socket connect failed: " + fallbackErr.getMessage());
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

            // Wait briefly for aurad response header so the daemon completes dispatch cleanly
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
