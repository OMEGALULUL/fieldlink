package app.fieldlink.office;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Reads what the office server wrote into this very APK when it was downloaded: the server's address and the
 * fingerprint of its certificate. It sits beside the signatures in the APK Signing Block, a place Android
 * reserves for extra entries, so the app's signature stays valid. The server side is app/install.py.
 */
final class ApkConfig {
    static final int ID = 0x464C4E4B; // "FLNK"
    final String address, pin;

    private ApkConfig(String address, String pin) {
        this.address = address;
        this.pin = pin;
    }

    /** Null when this copy didn't come from a server. */
    static ApkConfig read(String apk) {
        try (RandomAccessFile f = new RandomAccessFile(apk, "r")) {
            long end = f.length() - 22;
            for (long stop = Math.max(0, end - 65535); end >= stop && u32(f, end) != 0x06054b50L; end--) { }
            if (end < 0 || u32(f, end) != 0x06054b50L) return null;
            long directory = u32(f, end + 16);
            ByteBuffer tail = bytes(f, directory - 24, 24);
            long size = tail.getLong();
            byte[] magic = new byte[16];
            tail.get(magic);
            if (!"APK Sig Block 42".equals(new String(magic, "US-ASCII")) || size < 24 || size > 16 << 20) return null;
            ByteBuffer pairs = bytes(f, directory - size, (int) size - 24);
            while (pairs.remaining() >= 12) {
                long length = pairs.getLong();
                if (length < 4 || length > pairs.remaining()) return null;
                int id = pairs.getInt();
                byte[] value = new byte[(int) length - 4];
                pairs.get(value);
                if (id == ID) {
                    String[] lines = new String(value, "UTF-8").split("\n", -1);
                    return new ApkConfig(lines[0], lines.length > 1 ? lines[1] : "");
                }
            }
        } catch (IOException | RuntimeException ignored) {
            // an unreadable entry just means asking for the address
        }
        return null;
    }

    private static ByteBuffer bytes(RandomAccessFile f, long at, int count) throws IOException {
        byte[] b = new byte[count];
        f.seek(at);
        f.readFully(b);
        return ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static long u32(RandomAccessFile f, long at) throws IOException {
        return bytes(f, at, 4).getInt() & 0xffffffffL;
    }
}
