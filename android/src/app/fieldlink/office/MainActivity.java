package app.fieldlink.office;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.ContentValues;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Bitmap;
import android.net.Uri;
import android.net.http.SslCertificate;
import android.net.http.SslError;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Message;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.webkit.CookieManager;
import android.webkit.DownloadListener;
import android.webkit.SslErrorHandler;
import android.webkit.URLUtil;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * FieldLink's pages in a window of their own. The pages come from the office server, so the app itself hardly ever
 * needs an update. No page gets access to anything on the phone: there is no JavaScript bridge.
 */
public class MainActivity extends Activity {
    private static final int PICK_FILE = 1;
    private SharedPreferences prefs;
    private FrameLayout root;
    private WebView web, popup;
    private View popupBox, cover;
    private ValueCallback<Uri[]> picking;
    private boolean failed, unreachable;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        prefs = getSharedPreferences("server", MODE_PRIVATE);
        ApkConfig given = ApkConfig.read(getApplicationInfo().sourceDir);
        if (given != null && !(given.address + "|" + given.pin).equals(prefs.getString("given", ""))) {
            // First start, or a newer copy downloaded from the server: what it says wins.
            prefs.edit().putString("address", given.address).putString("pin", given.pin).putString("given", given.address + "|" + given.pin).apply();
        }
        root = new FrameLayout(this);
        root.setBackgroundColor(color(R.color.back));
        setContentView(root);
        web = newWebView();
        root.addView(web, fill());
        if (address().isEmpty()) askAddress("Where is your office server?", "Type the address FieldLink shows on the server. Your office can also give you a link that fills this in.");
        else if (state == null || web.restoreState(state) == null) web.loadUrl(address());
    }

    /** The server compares this with the app it hands out, to say when a newer one is ready. */
    @SuppressWarnings("deprecation")
    private int version() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0).versionCode;
        } catch (android.content.pm.PackageManager.NameNotFoundException e) {
            return 0;
        }
    }

    private String address() {
        return prefs.getString("address", "");
    }

    private String pin() {
        return prefs.getString("pin", "");
    }

    /** The office server itself, or the hostnames beside it that a tunnel uses for devices' own pages. */
    private boolean ours(String url) {
        Uri u = Uri.parse(url == null ? "" : url);
        return ("https".equals(u.getScheme()) || "http".equals(u.getScheme())) && Hosts.ours(Uri.parse(address()).getHost(), u.getHost());
    }

    /** Pages that may open in here: ours, and the Cloudflare login that can stand in front of them. */
    private boolean inside(String url) {
        Uri u = Uri.parse(url == null ? "" : url);
        return ours(url) || ("https".equals(u.getScheme()) && Hosts.login(u.getHost()));
    }

    // ---------- the web pages ----------

    private WebView newWebView() {
        final WebView v = new WebView(this);
        WebSettings s = v.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setSupportMultipleWindows(true);
        s.setBuiltInZoomControls(true);
        s.setDisplayZoomControls(false);
        s.setUseWideViewPort(true);
        s.setLoadWithOverviewMode(true);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setUserAgentString(s.getUserAgentString() + " FieldLinkApp/" + version());
        v.setBackgroundColor(color(R.color.back));
        v.setWebViewClient(new Pages());
        v.setWebChromeClient(new Windows());
        v.setDownloadListener(new DownloadListener() {
            @Override public void onDownloadStart(String url, String agent, String disposition, String mime, long length) {
                if (!ours(url)) return;
                if (isUpdate(url) && Build.VERSION.SDK_INT < 29) { // these need the browser to pass a file to the installer
                    startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE));
                } else {
                    if (isUpdate(url)) say("Downloading the update");
                    download(url, agent, disposition, mime);
                }
            }
        });
        return v;
    }

    private final class Pages extends WebViewClient {
        @SuppressWarnings("deprecation") // the older form is called on every version
        @Override public boolean shouldOverrideUrlLoading(WebView v, String url) {
            if (inside(url) || url.startsWith("about:")) return false;
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE));
            } catch (ActivityNotFoundException | SecurityException e) {
                say("Nothing on this phone can open that link.");
            }
            return true;
        }

        @Override public void onReceivedSslError(WebView v, final SslErrorHandler handler, SslError error) {
            final String seen = Pin.of(encoded(error.getCertificate()));
            if (!ours(error.getUrl()) || seen.isEmpty()) {
                handler.cancel();
            } else if (seen.equals(pin())) {
                handler.proceed();
            } else if (!pin().isEmpty()) {
                handler.cancel();
                failed = true;
                explain("This isn't the server this app was set up for",
                        "Its security certificate is different. If your office reinstalled FieldLink or gave the server a new address, download the app again from the server's install page. "
                                + "If not, don't log in here, and tell your office.", false);
            } else {
                new AlertDialog.Builder(MainActivity.this).setTitle("Is this your office server?").setCancelable(false)
                        .setMessage("Check that this code is the same as the one on the server's install page:\n\n" + seen.substring(0, 32).replaceAll("(.{4})(?=.)", "$1 "))
                        .setNegativeButton("Not the same", new DialogInterface.OnClickListener() {
                            @Override public void onClick(DialogInterface d, int which) {
                                handler.cancel();
                                askAddress("Where is your office server?", "That server's code didn't match. Check the address.");
                            }
                        })
                        .setPositiveButton("It's the same", new DialogInterface.OnClickListener() {
                            @Override public void onClick(DialogInterface d, int which) {
                                prefs.edit().putString("pin", seen).apply();
                                handler.proceed();
                            }
                        }).show();
            }
        }

        @Override public void onPageStarted(WebView v, String url, Bitmap icon) {
            if (v == web) failed = unreachable = false;
        }

        @Override public void onPageFinished(WebView v, String url) {
            if (v == web && !failed && cover != null && inside(url)) uncover();
        }

        @Override public void onReceivedError(WebView v, WebResourceRequest request, WebResourceError error) {
            if (v != web || !request.isForMainFrame() || failed) return;
            failed = unreachable = true;
            explain("You're offline, or the office can't be reached", "Check that you have signal, and that your VPN is on if your office uses one. Then try again.\n\nOffice server: " + address(), true);
        }
    }

    private static byte[] encoded(SslCertificate c) {
        byte[] b = c == null ? null : SslCertificate.saveState(c).getByteArray("x509-certificate");
        return b == null ? new byte[0] : b;
    }

    private final class Windows extends WebChromeClient {
        @Override public boolean onShowFileChooser(WebView v, ValueCallback<Uri[]> result, FileChooserParams params) {
            if (picking != null) picking.onReceiveValue(null);
            picking = result;
            try {
                startActivityForResult(new Intent(Intent.ACTION_GET_CONTENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE), PICK_FILE);
            } catch (ActivityNotFoundException e) {
                picking = null;
                return false;
            }
            return true;
        }

        /** A device's own web page opens on top, with a way back. */
        @Override public boolean onCreateWindow(WebView v, boolean dialog, boolean tapped, Message result) {
            if (!tapped) return false;
            closePopup();
            popup = newWebView();
            LinearLayout box = new LinearLayout(MainActivity.this);
            box.setOrientation(LinearLayout.VERTICAL);
            box.setBackgroundColor(color(R.color.back));
            Button back = button("Back to FieldLink", true);
            back.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View view) {
                    closePopup();
                }
            });
            box.addView(back, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
            box.addView(popup, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
            popupBox = box;
            root.addView(box, fill());
            ((WebView.WebViewTransport) result.obj).setWebView(popup);
            result.sendToTarget();
            return true;
        }

        @Override public void onCloseWindow(WebView v) {
            if (v == popup) closePopup();
        }

        @Override public void onReceivedTitle(WebView v, String title) {
            if (v != web) return;
            // While aiming an antenna the phone is watched, not touched.
            if (title != null && title.startsWith("Aim ")) getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
            else getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        }
    }

    private void closePopup() {
        if (popup == null) return;
        root.removeView(popupBox);
        final WebView old = popup;
        popup = null;
        popupBox = null;
        old.post(new Runnable() { // not while it is still in the middle of calling us
            @Override public void run() {
                old.destroy();
            }
        });
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        if (request != PICK_FILE || picking == null) return;
        picking.onReceiveValue(result == RESULT_OK && data != null && data.getData() != null ? new Uri[] {data.getData()} : null);
        picking = null;
    }

    @SuppressWarnings("deprecation")
    @Override public void onBackPressed() {
        if (popup != null) {
            if (popup.canGoBack()) popup.goBack();
            else closePopup();
        } else if (cover != null) {
            moveTaskToBack(true);
        } else {
            web.evaluateJavascript("(function(){var d=document.querySelectorAll('dialog[open]');if(d.length){d[d.length-1].close();return true}return false})()", new ValueCallback<String>() {
                @Override public void onReceiveValue(String closed) {
                    if ("true".equals(closed)) return;
                    if (web.canGoBack()) web.goBack();
                    else moveTaskToBack(true);
                }
            });
        }
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        if (cover == null) web.saveState(state);
    }

    @Override protected void onPause() {
        super.onPause();
        CookieManager.getInstance().flush();
        web.onPause();
    }

    @Override protected void onResume() {
        super.onResume();
        web.onResume();
        if (unreachable && cover != null && !address().isEmpty()) web.loadUrl(address()); // back from switching on Wi-Fi or the VPN
    }

    @Override protected void onDestroy() {
        closePopup();
        root.removeAllViews();
        web.destroy();
        super.onDestroy();
    }

    // ---------- saving files, such as a device backup ----------

    private static boolean isUpdate(String url) {
        return "/fieldlink.apk".equals(Uri.parse(url).getPath());
    }

    private void download(final String url, final String agent, final String disposition, final String mime) {
        final String name = URLUtil.guessFileName(url, disposition, mime), cookies = CookieManager.getInstance().getCookie(url), pin = pin();
        new Thread(new Runnable() {
            @Override public void run() {
                String message;
                final Uri[] saved = {null};
                HttpURLConnection c = null;
                try {
                    c = (HttpURLConnection) new URL(url).openConnection();
                    Pin.apply(c, pin);
                    c.setInstanceFollowRedirects(false);
                    c.setConnectTimeout(15000);
                    c.setReadTimeout(60000);
                    if (cookies != null) c.setRequestProperty("Cookie", cookies);
                    c.setRequestProperty("User-Agent", agent);
                    if (c.getResponseCode() != 200) throw new IOException("answer " + c.getResponseCode());
                    try (InputStream in = c.getInputStream(); OutputStream out = newFile(name, mime, saved)) {
                        byte[] b = new byte[16384];
                        for (int n; (n = in.read(b)) > 0; ) out.write(b, 0, n);
                    }
                    message = "Saved " + name + (Build.VERSION.SDK_INT >= 29 ? " in Downloads, FieldLink" : " in FieldLink's own files");
                } catch (Exception e) {
                    saved[0] = null;
                    message = "Couldn't save " + name + ". Try again.";
                } finally {
                    if (c != null) c.disconnect();
                }
                final String done = message;
                runOnUiThread(new Runnable() {
                    @Override public void run() {
                        if (!isUpdate(url) || saved[0] == null) {
                            say(done);
                            return;
                        }
                        try {
                            startActivity(new Intent(Intent.ACTION_VIEW).setDataAndType(saved[0], "application/vnd.android.package-archive").addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION));
                        } catch (ActivityNotFoundException | SecurityException e) {
                            say(done + ". Open it there to update.");
                        }
                    }
                });
            }
        }).start();
    }

    private OutputStream newFile(String name, String mime, Uri[] saved) throws IOException {
        if (Build.VERSION.SDK_INT >= 29) {
            ContentValues v = new ContentValues();
            v.put("_display_name", name);
            v.put("mime_type", mime == null || mime.isEmpty() ? "application/octet-stream" : mime);
            v.put("relative_path", Environment.DIRECTORY_DOWNLOADS + "/FieldLink");
            Uri at = getContentResolver().insert(Uri.parse("content://media/external/downloads"), v);
            OutputStream out = at == null ? null : getContentResolver().openOutputStream(at);
            if (out == null) throw new IOException("no place to save");
            saved[0] = at;
            return out;
        }
        return new FileOutputStream(new File(getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), name));
    }

    // ---------- the app's own few screens ----------

    private void explain(String title, String text, boolean retry) {
        LinearLayout box = newCover(title, text);
        if (retry) {
            Button again = button("Try again", true);
            again.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    ((Button) v).setText("Trying");
                    web.loadUrl(address());
                }
            });
            box.addView(again, spaced());
        }
        Button other = button("Change the server address", false);
        other.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                askAddress("Where is your office server?", "Type the address FieldLink shows on the server.");
            }
        });
        box.addView(other, spaced());
    }

    private void askAddress(String title, String text) {
        LinearLayout box = newCover(title, text);
        final EditText in = new EditText(this);
        in.setText(address());
        in.setHint("https://10.0.0.5:8450");
        in.setContentDescription("Server address");
        in.setSingleLine(true);
        in.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        in.setTextSize(TypedValue.COMPLEX_UNIT_SP, 19);
        in.setTextColor(color(R.color.ink));
        in.setHintTextColor(color(R.color.soft));
        box.addView(in, spaced());
        Button go = button("Connect", true);
        go.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                String a = in.getText().toString().trim();
                if (!a.contains("://")) a = "https://" + a;
                Uri u = Uri.parse(a);
                if (u.getHost() == null || u.getHost().isEmpty() || !("https".equals(u.getScheme()) || "http".equals(u.getScheme()))) {
                    in.setError("Type an address like https://10.0.0.5:8450");
                    return;
                }
                if (u.getPort() == -1 && u.getHost().matches("[0-9.]+")) a = u.getScheme() + "://" + u.getHost() + ":8450";
                boolean same = a.equals(address());
                prefs.edit().putString("address", a).putString("pin", same ? pin() : "").apply();
                web.clearSslPreferences();
                web.loadUrl(a);
            }
        });
        box.addView(go, spaced());
    }

    private LinearLayout newCover(String title, String text) {
        uncover();
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER_VERTICAL);
        int p = dp(24);
        box.setPadding(p, p, p, p);
        TextView t = new TextView(this);
        t.setText(title);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, 26);
        t.setTextColor(color(R.color.ink));
        t.setTypeface(t.getTypeface(), android.graphics.Typeface.BOLD);
        box.addView(t);
        TextView m = new TextView(this);
        m.setText(text);
        m.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        m.setTextColor(color(R.color.soft));
        m.setLineSpacing(0, 1.2f);
        box.addView(m, spaced());
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(color(R.color.back));
        scroll.addView(box);
        scroll.setClickable(true);
        cover = scroll;
        root.addView(scroll, fill());
        scroll.announceForAccessibility(title);
        return box;
    }

    private void uncover() {
        if (cover != null) root.removeView(cover);
        cover = null;
    }

    private Button button(String text, boolean main) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        b.setMinHeight(dp(52));
        b.setTextColor(color(main ? R.color.on_act : R.color.act));
        b.setBackgroundTintList(android.content.res.ColorStateList.valueOf(color(main ? R.color.act : R.color.back)));
        return b;
    }

    private void say(String text) {
        Toast.makeText(this, text, Toast.LENGTH_LONG).show();
    }

    @SuppressWarnings("deprecation")
    private int color(int id) {
        return getResources().getColor(id);
    }

    private int dp(int n) {
        return Math.round(n * getResources().getDisplayMetrics().density);
    }

    private static FrameLayout.LayoutParams fill() {
        return new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
    }

    private LinearLayout.LayoutParams spaced() {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.topMargin = dp(16);
        return p;
    }
}
