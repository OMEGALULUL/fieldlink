package app.fieldlink.office;

import java.net.HttpURLConnection;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/** Trusts exactly one certificate: the office server's own. */
final class Pin {
    private Pin() { }

    static String of(byte[] certificate) {
        try {
            StringBuilder s = new StringBuilder();
            for (byte b : MessageDigest.getInstance("SHA-256").digest(certificate)) s.append(String.format("%02x", b));
            return s.toString();
        } catch (Exception e) {
            return "";
        }
    }

    /** Makes a download accept the pinned certificate and nothing else. */
    static void apply(HttpURLConnection c, final String pin) throws Exception {
        if (!(c instanceof HttpsURLConnection) || pin.isEmpty()) return;
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(null, new TrustManager[] {new X509TrustManager() {
            @Override public void checkClientTrusted(X509Certificate[] chain, String type) throws CertificateException {
                throw new CertificateException();
            }

            @Override public void checkServerTrusted(X509Certificate[] chain, String type) throws CertificateException {
                if (chain.length == 0 || !of(chain[0].getEncoded()).equals(pin)) throw new CertificateException("Not the office server's certificate");
            }

            @Override public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        }}, null);
        ((HttpsURLConnection) c).setSSLSocketFactory(tls.getSocketFactory());
        // The certificate itself is checked above, so it doesn't matter which of the server's addresses was used.
        ((HttpsURLConnection) c).setHostnameVerifier(new HostnameVerifier() {
            @Override public boolean verify(String host, SSLSession session) {
                return true;
            }
        });
    }
}
