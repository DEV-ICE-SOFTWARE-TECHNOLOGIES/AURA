package dev.ice.aura;

import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PixelFormat;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.fonts.Font;
import android.graphics.fonts.FontFamily;
import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioTrack;
import android.os.Binder;
import android.os.IBinder;
import android.os.Looper;
import android.os.SystemClock;
import android.view.Display;
import android.view.Surface;
import android.view.SurfaceControl;

import java.io.BufferedInputStream;
import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.lang.reflect.Method;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;

/**
 * Clean-room Android 10-17 GPU-Accelerated SurfaceControl & WakeLock bridge for AURA
 * (All-in-One Universal Runtime for Android).
 *
 * Dual-licensed under MIT OR Apache-2.0.
 *
 * IPC Protocol (stdin/stdout):
 *   Startup stdout: "READY <width> <height> <refresh_hz>\n" or "ERR <msg>\n"
 *   stdin commands:
 *     'D' (0x44) + rotIdx(u8) + len(u32 LE) + displayList[len]
 *         -> GPU-accelerated HWUI (Skia Vulkan/GLES) vector replay via Surface.lockHardwareCanvas(), reply 'K'
 *     'F' (0x46) -> legacy shared mmap RGBA8888 framebuffer blit, reply 'K'
 *     'W' (0x57) -> poke IPowerManager.userActivity so screen stays awake
 *     'Q' (0x51) or EOF -> tear down SurfaceControl, release WakeLock, exit
 */
public final class AuraBridge {
    private static final int WAKE_LOCK_FLAGS = 0x2000000a; // SCREEN_BRIGHT_WAKE_LOCK | ON_AFTER_RELEASE

    private static final int OP_CLEAR = 0x01;
    private static final int OP_PUSH_CLIP = 0x02;
    private static final int OP_POP_CLIP = 0x03;
    private static final int OP_FILL_RECT = 0x04;
    private static final int OP_STROKE_RECT = 0x05;
    private static final int OP_STROKE_LINE = 0x06;
    private static final int OP_FILL_CIRCLE = 0x07;
    private static final int OP_STROKE_CIRCLE = 0x08;
    private static final int OP_STROKE_ARC = 0x09;
    private static final int OP_DRAW_TEXT = 0x0A;
    private static final int OP_STROKE_POLYLINE = 0x0B;

    private static Object sPowerManager;
    private static Method sUserActivity4;
    private static Method sUserActivity3;
    private static IBinder sWakeLockToken;
    private static boolean sWakeLockHeld = false;
    private static long sLastWakeMs = 0L;

    private static final Typeface[] sFonts = new Typeface[4];
    private static final Paint sFillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private static final Paint sRectPaint = new Paint(0);
    private static final Paint sStrokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private static final Paint sTextPaint = new Paint(Paint.ANTI_ALIAS_FLAG | Paint.SUBPIXEL_TEXT_FLAG);
    private static final RectF sArcRect = new RectF();
    private static final Paint.FontMetrics sFontMetrics = new Paint.FontMetrics();
    private static final short[][] sAudioClips = new short[16][];
    private static final int AUDIO_SAMPLE_RATE = 48000;
    private static final int STREAM_MUSIC = 3;

    // Polyphonic 8-voice USAGE_MEDIA AudioTrack mixer (eliminates amp-wakeup drops & muted ringer!)
    private static final Object sAudioLock = new Object();
    private static final short[][] sVoiceBuf = new short[8][];
    private static final int[] sVoicePos = new int[8];
    private static volatile boolean sAudioRunning = true;
    private static Thread sAudioThread;

    // Real Android IAudioService Binder interface (reads 100 steps with module or 15/25 stock!)
    private static Object sAudioService;
    private static int sVolCurrent = 10;
    private static int sVolMax = 15;

    private static void initAudioService() {
        try {
            Class<?> sm = Class.forName("android.os.ServiceManager");
            IBinder binder = (IBinder) sm.getMethod("getService", String.class).invoke(null, "audio");
            if (binder == null) return;
            Class<?> stub = Class.forName("android.media.IAudioService$Stub");
            sAudioService = stub.getMethod("asInterface", IBinder.class).invoke(null, binder);
            if (sAudioService == null) return;
            try {
                Object maxObj = sAudioService.getClass()
                        .getMethod("getStreamMaxVolume", int.class)
                        .invoke(sAudioService, STREAM_MUSIC);
                if (maxObj instanceof Integer) {
                    int m = (Integer) maxObj;
                    if (m >= 1 && m <= 200) sVolMax = m;
                }
            } catch (Throwable ignored) {}
            try {
                Object curObj = sAudioService.getClass()
                        .getMethod("getStreamVolume", int.class)
                        .invoke(sAudioService, STREAM_MUSIC);
                if (curObj instanceof Integer) {
                    int c = (Integer) curObj;
                    if (c >= 0 && c <= sVolMax) sVolCurrent = c;
                }
            } catch (Throwable ignored) {}
        } catch (Throwable ignored) {}
    }

    private static void setSystemMediaVolume(int index) {
        int clamped = Math.max(0, Math.min(sVolMax, index));
        sVolCurrent = clamped;
        if (sAudioService == null) return;
        for (Method m : sAudioService.getClass().getMethods()) {
            if (!"setStreamVolume".equals(m.getName())) continue;
            Class<?>[] pt = m.getParameterTypes();
            if (pt.length < 3 || pt[0] != int.class || pt[1] != int.class || pt[2] != int.class) {
                continue;
            }
            Object[] args = new Object[pt.length];
            args[0] = STREAM_MUSIC;
            args[1] = clamped;
            args[2] = 0; // flags = 0 (AURA renders its own IBM Carbon Volume HUD)
            for (int i = 3; i < pt.length; i++) {
                if (pt[i] == String.class) args[i] = "android";
                else if (pt[i] == int.class) args[i] = 0;
                else if (pt[i] == boolean.class) args[i] = Boolean.FALSE;
                else args[i] = null;
            }
            try {
                m.invoke(sAudioService, args);
                return;
            } catch (Throwable ignored) {}
        }
    }

    private static void storeAudioClip(int id, byte[] pcmLe) {
        if (id < 0 || id >= sAudioClips.length || pcmLe == null || pcmLe.length < 4) return;
        int n = pcmLe.length / 2;
        short[] samples = new short[n];
        for (int i = 0; i < n; i++) {
            int lo = pcmLe[i * 2] & 0xFF;
            int hi = pcmLe[i * 2 + 1];
            samples[i] = (short) ((hi << 8) | lo);
        }
        sAudioClips[id] = samples;
    }

    private static void startAudioMixer() {
        sAudioRunning = true;
        sAudioThread = new Thread(new Runnable() {
            @Override
            public void run() {
                final int chunkSamples = 960; // 20 ms @ 48 kHz
                short[] mix = new short[chunkSamples];
                AudioTrack track = null;
                boolean playing = false;
                int silentChunks = 0;
                try {
                    while (sAudioRunning) {
                        boolean anyActive = false;
                        synchronized (sAudioLock) {
                            for (int i = 0; i < chunkSamples; i++) mix[i] = 0;
                            for (int v = 0; v < sVoiceBuf.length; v++) {
                                short[] src = sVoiceBuf[v];
                                if (src == null) continue;
                                anyActive = true;
                                int pos = sVoicePos[v];
                                int rem = src.length - pos;
                                int take = Math.min(rem, chunkSamples);
                                for (int i = 0; i < take; i++) {
                                    int sum = mix[i] + src[pos + i];
                                    if (sum > 32767) sum = 32767;
                                    else if (sum < -32768) sum = -32768;
                                    mix[i] = (short) sum;
                                }
                                pos += take;
                                if (pos >= src.length) {
                                    sVoiceBuf[v] = null;
                                    sVoicePos[v] = 0;
                                } else {
                                    sVoicePos[v] = pos;
                                }
                            }
                            if (!anyActive && !playing) {
                                try {
                                    sAudioLock.wait(250);
                                } catch (InterruptedException ie) {
                                    break;
                                }
                                continue;
                            }
                        }

                        if (track == null) {
                            int minBuf = AudioTrack.getMinBufferSize(
                                    AUDIO_SAMPLE_RATE,
                                    AudioFormat.CHANNEL_OUT_MONO,
                                    AudioFormat.ENCODING_PCM_16BIT);
                            int bufBytes = Math.max(minBuf * 2, chunkSamples * 4);
                            AudioAttributes attrs = new AudioAttributes.Builder()
                                    .setUsage(AudioAttributes.USAGE_MEDIA)
                                    .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                                    .build();
                            AudioFormat fmt = new AudioFormat.Builder()
                                    .setSampleRate(AUDIO_SAMPLE_RATE)
                                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                                    .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                                    .build();
                            track = new AudioTrack.Builder()
                                    .setAudioAttributes(attrs)
                                    .setAudioFormat(fmt)
                                    .setBufferSizeInBytes(bufBytes)
                                    .setTransferMode(AudioTrack.MODE_STREAM)
                                    .build();
                            if (track.getState() != AudioTrack.STATE_INITIALIZED) {
                                track.release();
                                track = null;
                                Thread.sleep(200);
                                continue;
                            }
                            track.setVolume(1.0f);
                        }

                        if (!playing) {
                            track.play();
                            playing = true;
                            silentChunks = 0;
                        }
                        track.write(mix, 0, chunkSamples, AudioTrack.WRITE_BLOCKING);

                        if (anyActive) {
                            silentChunks = 0;
                        } else {
                            silentChunks++;
                            if (silentChunks >= 120) { // ~2.4s silence -> sleep amp cleanly
                                try { track.pause(); } catch (Throwable ignored) {}
                                try { track.flush(); } catch (Throwable ignored) {}
                                playing = false;
                                silentChunks = 0;
                            }
                        }
                    }
                } catch (Throwable err) {
                    System.err.println("AuraBridge audio mixer error: " + err);
                    System.err.flush();
                } finally {
                    if (track != null) {
                        try { track.stop(); } catch (Throwable ignored) {}
                        try { track.release(); } catch (Throwable ignored) {}
                    }
                }
            }
        }, "aura-audio-mixer");
        sAudioThread.setDaemon(true);
        sAudioThread.start();
    }

    private static void playSoundAsync(int id) {
        if (id < 0 || id >= sAudioClips.length) return;
        short[] samples = sAudioClips[id];
        if (samples == null || samples.length == 0) return;
        synchronized (sAudioLock) {
            int slot = -1;
            int oldestPos = -1;
            for (int v = 0; v < sVoiceBuf.length; v++) {
                if (sVoiceBuf[v] == null) {
                    slot = v;
                    break;
                }
                if (sVoicePos[v] > oldestPos) {
                    oldestPos = sVoicePos[v];
                    slot = v;
                }
            }
            if (slot >= 0) {
                sVoiceBuf[slot] = samples;
                sVoicePos[slot] = 0;
            }
            sAudioLock.notifyAll();
        }
    }

    static {
        sFillPaint.setStyle(Paint.Style.FILL);
        sRectPaint.setStyle(Paint.Style.FILL);
        sStrokePaint.setStyle(Paint.Style.STROKE);
        sStrokePaint.setStrokeCap(Paint.Cap.SQUARE);
        sStrokePaint.setStrokeJoin(Paint.Join.MITER);
        sTextPaint.setStyle(Paint.Style.FILL);
        sTextPaint.setHinting(Paint.HINTING_ON);
    }

    private static void initSystemTypefaces() {
        // Standalone app_process64 does not inherit Zygote's preloaded font map on Android 14-17.
        // Calling loadPreinstalledSystemFontMap() initializes libhwui's gDefaultTypeface cleanly!
        try {
            Method m = Typeface.class.getDeclaredMethod("loadPreinstalledSystemFontMap");
            m.setAccessible(true);
            m.invoke(null);
        } catch (Throwable ignored) {}
    }

    private static Typeface loadSingleTtf(File f) {
        if (f == null || !f.isFile() || f.length() <= 1024) return null;
        // 1. Android 10-17+ (API 29+) direct FontFamily -> CustomFallbackBuilder
        try {
            Font font = new Font.Builder(f).build();
            FontFamily family = new FontFamily.Builder(font).build();
            return new Typeface.CustomFallbackBuilder(family).build();
        } catch (Throwable e1) {
            System.err.println("AuraBridge: CustomFallbackBuilder failed for " + f.getName() + ": " + e1);
        }
        // 2. Classic createFromFile fallback
        try {
            Typeface tf = Typeface.createFromFile(f);
            if (tf != null) return tf;
        } catch (Throwable e2) {
            System.err.println("AuraBridge: createFromFile failed for " + f.getName() + ": " + e2);
        }
        return null;
    }

    private static void loadFonts(String fontDir) {
        initSystemTypefaces();
        String[] names = {
            "IBMPlexSans-Light.ttf",
            "IBMPlexSans-Regular.ttf",
            "IBMPlexSans-Medium.ttf",
            "IBMPlexMono-Regular.ttf"
        };
        for (int i = 0; i < 4; i++) {
            Typeface tf = null;
            if (fontDir != null && !fontDir.isEmpty()) {
                tf = loadSingleTtf(new File(fontDir, names[i]));
            }
            if (tf != null) {
                try {
                    // Register first loaded IBM Plex font as libhwui's native default if still unset
                    Method setDef = Typeface.class.getDeclaredMethod("setDefault", Typeface.class);
                    setDef.setAccessible(true);
                    if (i == 1) setDef.invoke(null, tf);
                } catch (Throwable ignored) {}
            }
            sFonts[i] = tf;
        }
        // Fill any missing slot with a loaded IBM Plex face or verified system Typeface (never null!)
        Typeface anyLoaded = sFonts[1] != null ? sFonts[1]
                : (sFonts[0] != null ? sFonts[0] : (sFonts[2] != null ? sFonts[2] : sFonts[3]));
        for (int i = 0; i < 4; i++) {
            if (sFonts[i] == null) {
                sFonts[i] = anyLoaded != null ? anyLoaded : Typeface.SANS_SERIF;
            }
        }
        if (sFonts[1] != null) {
            try {
                Method setDef = Typeface.class.getDeclaredMethod("setDefault", Typeface.class);
                setDef.setAccessible(true);
                setDef.invoke(null, sFonts[1]);
            } catch (Throwable ignored) {}
            sTextPaint.setTypeface(sFonts[1]);
        }
        System.err.flush();
    }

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
                // Detect highest native refresh rate for current resolution (e.g. 120Hz on Pixel 7 Pro)
                try {
                    Object modesObj = di.getClass().getField("supportedModes").get(di);
                    if (modesObj instanceof Display.Mode[]) {
                        Display.Mode[] modes = (Display.Mode[]) modesObj;
                        for (Display.Mode m : modes) {
                            if (m != null && m.getPhysicalWidth() == w && m.getPhysicalHeight() == h) {
                                int r = Math.round(m.getRefreshRate());
                                if (r > fps && r <= 240) fps = r;
                            }
                        }
                    }
                } catch (Throwable ignored) {}
            }
        } catch (Throwable ignored) {}
        if (w < 240 || h < 240 || w > 4096 || h > 4096) return null;
        return new int[]{w, h, fps};
    }

    private static void requestHighRefreshRate(SurfaceControl.Transaction tx, SurfaceControl sc, int fps) {
        if (fps <= 60) return;
        // Android 12+ (API 31+): setFrameRate(SurfaceControl, float, int compatibility, int changeStrategy)
        try {
            Method m4 = tx.getClass().getMethod(
                    "setFrameRate", SurfaceControl.class, float.class, int.class, int.class);
            m4.invoke(tx, sc, (float) fps, 1 /* FIXED_SOURCE */, 1 /* CHANGE_FRAME_RATE_ALWAYS */);
            return;
        } catch (Throwable ignored) {}
        // Android 11 (API 30): setFrameRate(SurfaceControl, float, int compatibility)
        try {
            Method m3 = tx.getClass().getMethod(
                    "setFrameRate", SurfaceControl.class, float.class, int.class);
            m3.invoke(tx, sc, (float) fps, 1 /* FIXED_SOURCE */);
        } catch (Throwable ignored) {}
    }

    private static void readFully(InputStream in, byte[] dst, int len) throws IOException {
        int off = 0;
        while (off < len) {
            int n = in.read(dst, off, len - off);
            if (n < 0) throw new EOFException();
            off += n;
        }
    }

    private static int readIntLE(byte[] b, int o) {
        return (b[o] & 0xFF)
                | ((b[o + 1] & 0xFF) << 8)
                | ((b[o + 2] & 0xFF) << 16)
                | ((b[o + 3] & 0xFF) << 24);
    }

    private static int readU16LE(byte[] b, int o) {
        return (b[o] & 0xFF) | ((b[o + 1] & 0xFF) << 8);
    }

    private static float readFloatLE(byte[] b, int o) {
        return Float.intBitsToFloat(readIntLE(b, o));
    }

    private static int readRgbaColor(byte[] b, int o) {
        int r = b[o] & 0xFF;
        int g = b[o + 1] & 0xFF;
        int bl = b[o + 2] & 0xFF;
        int a = b[o + 3] & 0xFF;
        return Color.argb(a, r, g, bl);
    }

    private static void replayDisplayList(Canvas canvas, byte[] buf, int len, int rotIdx, int physW, int physH) {
        int rootSave = canvas.save();
        if (rotIdx == 1) { // 90 deg CW
            canvas.translate(physW, 0f);
            canvas.rotate(90f);
        } else if (rotIdx == 2) { // 180 deg
            canvas.translate(physW, physH);
            canvas.rotate(180f);
        } else if (rotIdx == 3) { // 270 deg CW
            canvas.translate(0f, physH);
            canvas.rotate(270f);
        }

        int pos = 0;
        int clipDepth = 0;
        while (pos < len) {
            int op = buf[pos++] & 0xFF;
            switch (op) {
                case OP_CLEAR: {
                    if (pos + 4 > len) break;
                    int col = readRgbaColor(buf, pos);
                    pos += 4;
                    canvas.drawColor(col);
                    break;
                }
                case OP_PUSH_CLIP: {
                    if (pos + 16 > len) break;
                    float x = readFloatLE(buf, pos);
                    float y = readFloatLE(buf, pos + 4);
                    float w = readFloatLE(buf, pos + 8);
                    float h = readFloatLE(buf, pos + 12);
                    pos += 16;
                    canvas.save();
                    clipDepth++;
                    canvas.clipRect(x, y, x + w, y + h);
                    break;
                }
                case OP_POP_CLIP: {
                    if (clipDepth > 0) {
                        canvas.restore();
                        clipDepth--;
                    }
                    break;
                }
                case OP_FILL_RECT: {
                    if (pos + 20 > len) break;
                    float x = readFloatLE(buf, pos);
                    float y = readFloatLE(buf, pos + 4);
                    float w = readFloatLE(buf, pos + 8);
                    float h = readFloatLE(buf, pos + 12);
                    int col = readRgbaColor(buf, pos + 16);
                    pos += 20;
                    sRectPaint.setColor(col);
                    canvas.drawRect(x, y, x + w, y + h, sRectPaint);
                    break;
                }
                case OP_STROKE_RECT: {
                    if (pos + 24 > len) break;
                    float x = readFloatLE(buf, pos);
                    float y = readFloatLE(buf, pos + 4);
                    float w = readFloatLE(buf, pos + 8);
                    float h = readFloatLE(buf, pos + 12);
                    float sw = readFloatLE(buf, pos + 16);
                    int col = readRgbaColor(buf, pos + 20);
                    pos += 24;
                    sStrokePaint.setStrokeWidth(sw);
                    sStrokePaint.setColor(col);
                    canvas.drawRect(x, y, x + w, y + h, sStrokePaint);
                    break;
                }
                case OP_STROKE_LINE: {
                    if (pos + 24 > len) break;
                    float x0 = readFloatLE(buf, pos);
                    float y0 = readFloatLE(buf, pos + 4);
                    float x1 = readFloatLE(buf, pos + 8);
                    float y1 = readFloatLE(buf, pos + 12);
                    float sw = readFloatLE(buf, pos + 16);
                    int col = readRgbaColor(buf, pos + 20);
                    pos += 24;
                    sStrokePaint.setStrokeWidth(sw);
                    sStrokePaint.setColor(col);
                    canvas.drawLine(x0, y0, x1, y1, sStrokePaint);
                    break;
                }
                case OP_FILL_CIRCLE: {
                    if (pos + 16 > len) break;
                    float cx = readFloatLE(buf, pos);
                    float cy = readFloatLE(buf, pos + 4);
                    float r = readFloatLE(buf, pos + 8);
                    int col = readRgbaColor(buf, pos + 12);
                    pos += 16;
                    sFillPaint.setColor(col);
                    canvas.drawCircle(cx, cy, r, sFillPaint);
                    break;
                }
                case OP_STROKE_CIRCLE: {
                    if (pos + 20 > len) break;
                    float cx = readFloatLE(buf, pos);
                    float cy = readFloatLE(buf, pos + 4);
                    float r = readFloatLE(buf, pos + 8);
                    float sw = readFloatLE(buf, pos + 12);
                    int col = readRgbaColor(buf, pos + 16);
                    pos += 20;
                    sStrokePaint.setStrokeWidth(sw);
                    sStrokePaint.setColor(col);
                    canvas.drawCircle(cx, cy, r, sStrokePaint);
                    break;
                }
                case OP_STROKE_ARC: {
                    if (pos + 28 > len) break;
                    float cx = readFloatLE(buf, pos);
                    float cy = readFloatLE(buf, pos + 4);
                    float r = readFloatLE(buf, pos + 8);
                    float startDeg = readFloatLE(buf, pos + 12);
                    float sweepDeg = readFloatLE(buf, pos + 16);
                    float sw = readFloatLE(buf, pos + 20);
                    int col = readRgbaColor(buf, pos + 24);
                    pos += 28;
                    sArcRect.set(cx - r, cy - r, cx + r, cy + r);
                    sStrokePaint.setStrokeWidth(sw);
                    sStrokePaint.setColor(col);
                    canvas.drawArc(sArcRect, startDeg, sweepDeg, false, sStrokePaint);
                    break;
                }
                case OP_DRAW_TEXT: {
                    if (pos + 19 > len) break;
                    float x = readFloatLE(buf, pos);
                    float topY = readFloatLE(buf, pos + 4);
                    float px = readFloatLE(buf, pos + 8);
                    int faceId = buf[pos + 12] & 0xFF;
                    int col = readRgbaColor(buf, pos + 13);
                    int slen = readU16LE(buf, pos + 17);
                    pos += 19;
                    if (pos + slen > len) {
                        pos = len;
                        break;
                    }
                    String text = new String(buf, pos, slen, java.nio.charset.StandardCharsets.UTF_8);
                    pos += slen;
                    sTextPaint.setTypeface(sFonts[faceId & 3]);
                    sTextPaint.setTextSize(px);
                    sTextPaint.setColor(col);
                    sTextPaint.getFontMetrics(sFontMetrics);
                    float baseline = topY - sFontMetrics.ascent;
                    canvas.drawText(text, x, baseline, sTextPaint);
                    break;
                }
                case OP_STROKE_POLYLINE: {
                    if (pos + 11 > len) break;
                    boolean closed = buf[pos] != 0;
                    float sw = readFloatLE(buf, pos + 1);
                    int col = readRgbaColor(buf, pos + 5);
                    int count = readU16LE(buf, pos + 9);
                    pos += 11;
                    int bytesNeeded = count * 8;
                    if (pos + bytesNeeded > len) {
                        pos = len;
                        break;
                    }
                    Path polyPath = new Path();
                    for (int i = 0; i < count; i++) {
                        float px = readFloatLE(buf, pos);
                        float py = readFloatLE(buf, pos + 4);
                        pos += 8;
                        if (i == 0) polyPath.moveTo(px, py);
                        else polyPath.lineTo(px, py);
                    }
                    if (closed) polyPath.close();
                    sStrokePaint.setStrokeWidth(sw);
                    sStrokePaint.setColor(col);
                    canvas.drawPath(polyPath, sStrokePaint);
                    break;
                }
                default:
                    pos = len;
                    break;
            }
        }
        canvas.restoreToCount(rootSave);
    }

    public static void main(String[] args) {
        if (args.length < 1) {
            System.out.println("ERR missing framebuffer path");
            System.out.flush();
            System.exit(1);
        }
        String fbPath = args[0];
        String fontDir = args.length >= 2 ? args[1] : null;

        try {
            if (Looper.myLooper() == null) Looper.prepareMainLooper();
        } catch (Throwable ignored) {}

        loadFonts(fontDir);
        initPowerManager();
        initAudioService();
        startAudioMixer();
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
        MappedByteBuffer mapped = null;
        Bitmap bmp = null;

        try {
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
            requestHighRefreshRate(tx, sc, fps);
            tx.apply();

            surface = new Surface(sc);

            OutputStream out = System.out;
            out.write(("READY " + w + " " + h + " " + fps + " " + sVolCurrent + " " + sVolMax + "\n")
                    .getBytes("UTF-8"));
            out.flush();

            BufferedInputStream in = new BufferedInputStream(System.in, 65536);
            byte[] header = new byte[5];
            byte[] dlBuf = new byte[65536];
            boolean useHardwareCanvas = true;
            int cmd;
            while ((cmd = in.read()) != -1) {
                if (cmd == 'D') {
                    readFully(in, header, 5);
                    int rotIdx = header[0] & 0x03;
                    int dlLen = readIntLE(header, 1);
                    if (dlLen > 0 && dlLen <= 8 * 1024 * 1024) {
                        if (dlBuf.length < dlLen) {
                            dlBuf = new byte[Math.max(dlLen, dlBuf.length * 2)];
                        }
                        readFully(in, dlBuf, dlLen);
                        Canvas canvas = null;
                        if (useHardwareCanvas) {
                            try {
                                canvas = surface.lockHardwareCanvas();
                            } catch (Throwable hwErr) {
                                System.err.println("AuraBridge: lockHardwareCanvas failed, falling back to software Canvas: " + hwErr);
                                System.err.flush();
                                useHardwareCanvas = false;
                            }
                        }
                        if (canvas == null) {
                            canvas = surface.lockCanvas(null);
                        }
                        if (canvas != null) {
                            try {
                                replayDisplayList(canvas, dlBuf, dlLen, rotIdx, w, h);
                            } finally {
                                surface.unlockCanvasAndPost(canvas);
                            }
                        }
                    }
                    out.write('K');
                    out.flush();
                } else if (cmd == 'F') {
                    // Lazy-init mmap framebuffer only if legacy pixel-blit command is used
                    if (mapped == null) {
                        raf = new RandomAccessFile(fbPath, "rw");
                        if (raf.length() < fbBytes) raf.setLength(fbBytes);
                        mapped = raf.getChannel().map(FileChannel.MapMode.READ_ONLY, 0, fbBytes);
                        bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
                    }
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
                } else if (cmd == 'A') {
                    // Preload 48kHz 16-bit mono PCM clip: id(u8) + len(u32 LE) + pcm[len]
                    readFully(in, header, 5);
                    int id = header[0] & 0xFF;
                    int pcmLen = readIntLE(header, 1);
                    if (pcmLen > 0 && pcmLen <= 2 * 1024 * 1024) {
                        byte[] clip = new byte[pcmLen];
                        readFully(in, clip, pcmLen);
                        storeAudioClip(id, clip);
                    }
                } else if (cmd == 'P') {
                    int id = in.read();
                    if (id >= 0) {
                        playSoundAsync(id);
                    }
                } else if (cmd == 'V') {
                    readFully(in, header, 2);
                    int vol = readU16LE(header, 0);
                    setSystemMediaVolume(vol);
                } else if (cmd == 'W') {
                    pokeWake();
                } else if (cmd == 'Q') {
                    break;
                }
            }
        } catch (Throwable t) {
            t.printStackTrace(System.err);
            System.err.flush();
            try {
                System.out.println("ERR " + t.getClass().getSimpleName() + ": " + t.getMessage());
                System.out.flush();
            } catch (Throwable ignored) {}
        } finally {
            sAudioRunning = false;
            synchronized (sAudioLock) {
                sAudioLock.notifyAll();
            }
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
            // Terminate standalone app_process64 immediately (HWUI RenderThread & Binder pool are non-daemon)
            System.exit(0);
        }
    }
}
