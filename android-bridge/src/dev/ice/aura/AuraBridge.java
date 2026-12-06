package dev.ice.aura;

import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.PixelFormat;
import android.os.Binder;
import android.os.IBinder;
import android.os.Looper;
import android.os.SystemClock;
import android.view.Display;
import android.view.Surface;
import android.view.SurfaceControl;

import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.lang.reflect.Method;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;

/**
 * Clean-room Android 10-17 SurfaceControl & WakeLock bridge for AURA
 * (All-in-One Universal Runtime for Android).
 *
 * Dual-licensed under MIT OR Apache-2.0.
 *
 * IPC Protocol (stdin/stdout):
 *   Startup stdout: "READY <width> <height> <refresh_hz>\n" or "ERR <msg>\n"
 *   stdin commands:
 *     'F' (0x46) -> blit shared mmap RGBA8888 framebuffer to SurfaceControl, reply 'K'
 *     'W' (0x57) -> poke IPowerManager.userActivity so screen stays awake
 *     'Q' (0x51) or EOF -> tear down SurfaceControl, release WakeLock, exit
 */
public final class AuraBridge {
    private static final int WAKE_LOCK_FLAGS = 0x2000000a; // SCREEN_BRIGHT_WAKE_LOCK | ON_AFTER_RELEASE

    private static Object sPowerManager;
    private static Method sUserActivity4;
    private static Method sUserActivity3;
    private static IBinder sWakeLockToken;
    private static boolean sWakeLockHeld = false;
    private static long sLastWakeMs = 0L;

    private static void initPowerManager() {
        try {
            Class<?> sm = Class.forName("android.os.ServiceManager");
            IBinder binder = (IBinder) sm.getMethod("getService", String.class).invoke(null, "power");
            if (binder == null) return;
            Class<?> stub = Class.forName("android.os.IPowerManager$Stub");
            sPowerManager = stub.getMethod("asInterface", IBinder.class).invoke(null, binder);
            if (sPowerManager == null) return;
            try {
                sUserActivity4 = sPowerManager.getClass()
                        .getMethod("userActivity", int.class, long.class, int.class, int.class);
            } catch (Throwable ignored) {}
            try {
                sUserActivity3 = sPowerManager.getClass()
                        .getMethod("userActivity", long.class, int.class, int.class);
            } catch (Throwable ignored) {}
        } catch (Throwable ignored) {}
    }

    private static void acquireWakeLock() {
        if (sPowerManager == null || sWakeLockHeld) return;
        sWakeLockToken = new Binder();
        for (Method m : sPowerManager.getClass().getMethods()) {
            if (!"acquireWakeLock".equals(m.getName())) continue;
            Class<?>[] pt = m.getParameterTypes();
            if (pt.length < 4) continue;
            if (!IBinder.class.isAssignableFrom(pt[0]) || pt[1] != int.class
                    || pt[2] != String.class || pt[3] != String.class) {
                continue;
            }
            Object[] args = new Object[pt.length];
            args[0] = sWakeLockToken;
            args[1] = WAKE_LOCK_FLAGS;
            args[2] = "AURA-Runtime";
            args[3] = "android";
            for (int i = 4; i < pt.length; i++) {
                if (pt[i] == int.class) args[i] = Display.DEFAULT_DISPLAY;
                else if (pt[i] == boolean.class) args[i] = Boolean.FALSE;
                else args[i] = null;
            }
            try {
                m.invoke(sPowerManager, args);
                sWakeLockHeld = true;
                return;
            } catch (Throwable ignored) {}
        }
    }

    private static void releaseWakeLock() {
        if (sPowerManager == null || !sWakeLockHeld || sWakeLockToken == null) return;
        sWakeLockHeld = false;
        try {
            Method rel = sPowerManager.getClass().getMethod("releaseWakeLock", IBinder.class, int.class);
            rel.invoke(sPowerManager, sWakeLockToken, 0);
        } catch (Throwable ignored) {}
    }

    private static void pokeWake() {
        if (sPowerManager == null) return;
        long now = SystemClock.uptimeMillis();
        if (now - sLastWakeMs < 2500L) return;
        sLastWakeMs = now;
        try {
            if (sUserActivity4 != null) {
                sUserActivity4.invoke(sPowerManager, Display.DEFAULT_DISPLAY, now, 0, 0);
            } else if (sUserActivity3 != null) {
                sUserActivity3.invoke(sPowerManager, now, 0, 0);
            }
        } catch (Throwable ignored) {}
    }

    private static int[] queryDisplayMetrics() {
        int w = 0, h = 0, fps = 60;
        try {
            Class<?> dmgCls = Class.forName("android.hardware.display.DisplayManagerGlobal");
            Object dmg = dmgCls.getMethod("getInstance").invoke(null);
            Object di = dmgCls.getMethod("getDisplayInfo", int.class).invoke(dmg, Display.DEFAULT_DISPLAY);
            if (di != null) {
                try {
                    Object mode = di.getClass().getMethod("getMode").invoke(di);
                    if (mode instanceof Display.Mode) {
                        Display.Mode m = (Display.Mode) mode;
                        w = m.getPhysicalWidth();
                        h = m.getPhysicalHeight();
                        int r = Math.round(m.getRefreshRate());
                        if (r >= 30 && r <= 240) fps = r;
                    }
                } catch (Throwable ignored) {}
                if (w <= 0 || h <= 0) {
                    w = di.getClass().getField("logicalWidth").getInt(di);
                    h = di.getClass().getField("logicalHeight").getInt(di);
                }
            }
        } catch (Throwable ignored) {}
        if (w < 240 || h < 240 || w > 4096 || h > 4096) return null;
        return new int[]{w, h, fps};
    }

    public static void main(String[] args) {
        if (args.length < 1) {
            System.out.println("ERR missing framebuffer path");
            System.out.flush();
            System.exit(1);
        }
        String fbPath = args[0];

        try {
            if (Looper.myLooper() == null) Looper.prepareMainLooper();
        } catch (Throwable ignored) {}

        initPowerManager();
        acquireWakeLock();
        pokeWake();

        int[] metrics = queryDisplayMetrics();
        if (metrics == null) {
            releaseWakeLock();
            System.out.println("ERR display query failed");
            System.out.flush();
            System.exit(2);
        }
        int w = metrics[0];
        int h = metrics[1];
        int fps = metrics[2];
        long fbBytes = (long) w * (long) h * 4L;

        SurfaceControl sc = null;
        Surface surface = null;
        RandomAccessFile raf = null;

        try {
            raf = new RandomAccessFile(fbPath, "rw");
            if (raf.length() < fbBytes) raf.setLength(fbBytes);
            MappedByteBuffer mapped = raf.getChannel().map(FileChannel.MapMode.READ_ONLY, 0, fbBytes);
            Bitmap bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);

            SurfaceControl.Builder builder = new SurfaceControl.Builder()
                    .setName("AURA-Runtime")
                    .setBufferSize(w, h)
                    .setFormat(PixelFormat.RGBA_8888);
            try {
                builder.getClass().getMethod("setOpaque", boolean.class).invoke(builder, true);
            } catch (Throwable ignored) {}
            sc = builder.build();

            SurfaceControl.Transaction tx = new SurfaceControl.Transaction();
            tx.setLayer(sc, Integer.MAX_VALUE - 1);
            tx.setPosition(sc, 0f, 0f);
            tx.setVisibility(sc, true);
            tx.apply();

            surface = new Surface(sc);

            OutputStream out = System.out;
            out.write(("READY " + w + " " + h + " " + fps + "\n").getBytes("UTF-8"));
            out.flush();

            InputStream in = System.in;
            int cmd;
            while ((cmd = in.read()) != -1) {
                if (cmd == 'F') {
                    mapped.position(0);
                    bmp.copyPixelsFromBuffer(mapped);
                    Canvas canvas = null;
                    try {
                        canvas = surface.lockHardwareCanvas();
                    } catch (Throwable ignored) {}
                    if (canvas == null) {
                        canvas = surface.lockCanvas(null);
                    }
                    if (canvas != null) {
                        canvas.drawBitmap(bmp, 0f, 0f, null);
                        surface.unlockCanvasAndPost(canvas);
                    }
                    out.write('K');
                    out.flush();
                } else if (cmd == 'W') {
                    pokeWake();
                } else if (cmd == 'Q') {
                    break;
                }
            }
        } catch (Throwable t) {
            try {
                System.out.println("ERR " + t.getClass().getSimpleName() + ": " + t.getMessage());
                System.out.flush();
            } catch (Throwable ignored) {}
        } finally {
            releaseWakeLock();
            if (surface != null) {
                try { surface.release(); } catch (Throwable ignored) {}
            }
            if (sc != null) {
                try {
                    new SurfaceControl.Transaction()
                            .setVisibility(sc, false)
                            .reparent(sc, null)
                            .apply();
                } catch (Throwable ignored) {}
                try { sc.release(); } catch (Throwable ignored) {}
            }
            if (raf != null) {
                try { raf.close(); } catch (Throwable ignored) {}
            }
        }
    }
}
