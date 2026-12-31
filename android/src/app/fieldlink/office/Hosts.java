package app.fieldlink.office;

import java.util.Locale;

/** Decides which addresses belong to the office server. */
final class Hosts {
    private Hosts() { }

    /** fieldlink.example.com also owns fieldlink-1.example.com, fieldlink-2.example.com and so on. Nothing else. */
    static boolean ours(String server, String host) {
        if (server == null || host == null || server.isEmpty()) return false;
        server = server.toLowerCase(Locale.ROOT);
        host = host.toLowerCase(Locale.ROOT);
        if (server.equals(host)) return true;
        int dot = server.indexOf('.');
        if (dot < 1 || server.matches("[0-9.]+")) return false;
        String first = server.substring(0, dot), rest = server.substring(dot);
        if (!host.startsWith(first + "-") || !host.endsWith(rest) || host.length() <= first.length() + 1 + rest.length()) return false;
        return host.substring(first.length() + 1, host.length() - rest.length()).matches("[0-9]{1,2}");
    }

    static boolean login(String host) {
        return host != null && host.toLowerCase(Locale.ROOT).endsWith(".cloudflareaccess.com");
    }
}
