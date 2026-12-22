package com.ahmed.housing;

import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.webkit.JavascriptInterface;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * المهندس لخدمات الإسكان — Android app.
 * WebView shell serving the shared app (app/src) from assets over
 * https://localhost/ (secure context: IndexedDB + ES modules work).
 * Drive sign-in: system browser + PKCE with the Android OAuth client
 * (package + registered signing SHA-1), redirect com.googleusercontent.apps.1062990595339-t6psoi59b5meavlr99kcujkjfouef39q:/oauth2redirect.
 * NOTE: Google disables custom URI schemes by default on new Android
 * clients; Ahmed must enable "Custom URI scheme" in Advanced Settings
 * of the housing-android OAuth client, else Google returns 400
 * invalid_request before consent. PKCE protects the code exchange.
 * Refresh/access tokens and the pending PKCE verifier/state are encrypted
 * with AndroidKeyStore and persisted, so the browser return still works
 * if Android recreates this activity (singleTask + onNewIntent) while
 * Ahmed is in the account chooser. Auth failures are stored and surfaced
 * via driveStatus instead of being silently dropped (sign-in loop fix
 * 2026-12-23). UI gets access token only.
 * Scope drive.file ONLY. No client secret (Android clients have none).
 */
public class MainActivity extends Activity {
    private static final String CLIENT_ID =
        "1062990595339-t6psoi59b5meavlr99kcujkjfouef39q.apps.googleusercontent.com";
    private static final String REDIRECT = "com.googleusercontent.apps.1062990595339-t6psoi59b5meavlr99kcujkjfouef39q:/oauth2redirect";
    private static final String SCOPE = "https://www.googleapis.com/auth/drive.file";
    private static final String PREFS = "drive_oauth";
    private static final int FILE_CHOOSER = 42;

    private WebView webView;
    private ValueCallback<Uri[]> fileCallback;
    private String pendingVerifier;
    private String pendingState;
    private int pendingCb = -1;
    private String accessToken;
    private long accessExpiresAt;
    private boolean signInInFlight;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        webView = new WebView(this);
        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setMediaPlaybackRequiresUserGesture(false);
        webView.addJavascriptInterface(new DriveBridge(), "AndroidDrive");
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView v, ValueCallback<Uri[]> cb,
                                             FileChooserParams params) {
                if (fileCallback != null) fileCallback.onReceiveValue(null);
                fileCallback = cb;
                Intent i = params.createIntent();
                try { startActivityForResult(i, FILE_CHOOSER); }
                catch (Exception e) { fileCallback = null; return false; }
                return true;
            }
        });
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest req) {
                Uri u = req.getUrl();
                if ("localhost".equals(u.getHost())) {
                    String path = u.getPath();
                    if (path == null || path.equals("/")) path = "/index.html";
                    try {
                        InputStream in = getAssets().open("www" + path);
                        return new WebResourceResponse(mime(path), "utf-8", in);
                    } catch (Exception e) {
                        return new WebResourceResponse("text/plain", "utf-8",
                            new ByteArrayInputStream(new byte[0]));
                    }
                }
                return null;
            }
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest req) {
                Uri u = req.getUrl();
                if ("localhost".equals(u.getHost())) return false;
                try { startActivity(new Intent(Intent.ACTION_VIEW, u)); }
                catch (Exception ignored) {}
                return true;
            }
        });
        setContentView(webView);
        restoreAccessToken();
        if (savedInstanceState == null) webView.loadUrl("https://localhost/index.html");
        handleOAuthIntent(getIntent());
    }

    private String mime(String p) {
        if (p.endsWith(".html")) return "text/html";
        if (p.endsWith(".js") || p.endsWith(".mjs")) return "text/javascript";
        if (p.endsWith(".css")) return "text/css";
        if (p.endsWith(".json") || p.endsWith(".webmanifest")) return "application/json";
        if (p.endsWith(".png")) return "image/png";
        if (p.endsWith(".jpg") || p.endsWith(".jpeg")) return "image/jpeg";
        if (p.endsWith(".svg")) return "image/svg+xml";
        return "application/octet-stream";
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleOAuthIntent(intent);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == FILE_CHOOSER && fileCallback != null) {
            fileCallback.onReceiveValue(
                WebChromeClient.FileChooserParams.parseResult(resultCode, data));
            fileCallback = null;
        }
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) webView.goBack();
        else super.onBackPressed();
    }

    /* ---------------- OAuth ---------------- */

    private void handleOAuthIntent(Intent intent) {
        if (intent == null || intent.getData() == null) return;
        Uri u = intent.getData();
        if (!REDIRECT.startsWith(u.getScheme() + ":")) return; // reversed-client-id scheme
        // Consume the intent so a recreation cannot replay the same code
        // (authorization codes are single-use; replay = invalid_grant).
        setIntent(new Intent());
        String code = u.getQueryParameter("code");
        String state = u.getQueryParameter("state");
        String error = u.getQueryParameter("error");
        int cb = pendingCb; pendingCb = -1;
        signInInFlight = false;
        if (error != null || code == null) {
            clearPending();
            authError(cb, "access_denied".equals(error)
                ? "رفضت صلاحية Drive — دوس تسجيل دخول Drive ووافق على الصلاحية عشان المزامنة تشتغل"
                : "تعذّر تسجيل دخول Drive (" + error + ") — ابعت صورة الشاشة دي لسند");
            return;
        }
        // Dedupe: same code delivered twice (recreation) must not re-exchange.
        String codeHash = sha256Hex(code);
        if (codeHash.equals(prefs().getString("last_code_hash", ""))) {
            if (hasSession()) replyToken(cb);
            return;
        }
        // Pending verifier/state survive activity recreation via prefs.
        String expectedState = pendingState != null ? pendingState : storedSecret("pending_state_enc");
        String verifier = pendingVerifier != null ? pendingVerifier : storedSecret("pending_verifier_enc");
        if (expectedState == null || !expectedState.equals(state) || verifier == null) {
            clearPending();
            authError(cb, "تعذّر تسجيل دخول Drive (رجوع غير متوقع من المتصفح) — دوس تسجيل دخول Drive وحاول تاني، ولو اتكررت ابعت صورة الشاشة دي لسند");
            return;
        }
        prefs().edit().putString("last_code_hash", codeHash).apply();
        clearPending();
        new Thread(() -> {
            try {
                JSONObject tok = tokenRequest("grant_type=authorization_code"
                    + "&code=" + enc(code)
                    + "&client_id=" + enc(CLIENT_ID)
                    + "&redirect_uri=" + enc(REDIRECT)
                    + "&code_verifier=" + enc(verifier));
                saveTokens(tok);
                prefs().edit().remove("last_error").apply();
                replyToken(cb);
                notifyAuthEvent(true, null);
            } catch (Exception e) {
                authError(cb, "تسجيل دخول Drive فشل عند تأكيد Google — ابعت صورة الشاشة دي لسند [" + e.getMessage() + "]");
            }
        }).start();
    }

    private void startSignIn(int cb) {
        // Already waiting on the browser: just retarget the reply to the
        // newest JS promise instead of opening the chooser again (loop).
        long startedAt = prefs().getLong("pending_started_at", 0);
        if (signInInFlight && System.currentTimeMillis() - startedAt < 3 * 60 * 1000) {
            pendingCb = cb;
            return;
        }
        try {
            SecureRandom rnd = new SecureRandom();
            byte[] vb = new byte[32]; rnd.nextBytes(vb);
            pendingVerifier = b64url(vb);
            byte[] sb = new byte[16]; rnd.nextBytes(sb);
            pendingState = b64url(sb);
            String challenge = b64url(MessageDigest.getInstance("SHA-256")
                .digest(pendingVerifier.getBytes(StandardCharsets.US_ASCII)));
            pendingCb = cb;
            signInInFlight = true;
            prefs().edit()
                .putString("pending_verifier_enc", encrypt(pendingVerifier))
                .putString("pending_state_enc", encrypt(pendingState))
                .putLong("pending_started_at", System.currentTimeMillis())
                .remove("last_error")
                .apply();
            String url = "https://accounts.google.com/o/oauth2/v2/auth"
                + "?client_id=" + enc(CLIENT_ID)
                + "&redirect_uri=" + enc(REDIRECT)
                + "&response_type=code"
                + "&scope=" + enc(SCOPE)
                + "&code_challenge=" + challenge
                + "&code_challenge_method=S256"
                + "&state=" + pendingState
                + "&access_type=offline&prompt=consent";
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (Exception e) {
            signInInFlight = false;
            clearPending();
            authError(cb, "تعذّر فتح تسجيل دخول Google — حاول تاني");
        }
    }

    private JSONObject tokenRequest(String body) throws Exception {
        HttpURLConnection c = (HttpURLConnection)
            new URL("https://oauth2.googleapis.com/token").openConnection();
        c.setRequestMethod("POST");
        c.setDoOutput(true);
        c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
        c.setConnectTimeout(20000); c.setReadTimeout(20000);
        try (OutputStream os = c.getOutputStream()) {
            os.write(body.getBytes(StandardCharsets.UTF_8));
        }
        int code = c.getResponseCode();
        InputStream in = code < 400 ? c.getInputStream() : c.getErrorStream();
        StringBuilder sb = new StringBuilder();
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line; while ((line = r.readLine()) != null) sb.append(line);
        }
        JSONObject j = new JSONObject(sb.toString());
        if (code >= 400) throw new Exception("HTTP " + code + " " + j.optString("error", ""));
        return j;
    }

    private synchronized void saveTokens(JSONObject tok) throws Exception {
        accessToken = tok.getString("access_token");
        accessExpiresAt = System.currentTimeMillis()
            + Math.max(60, tok.optLong("expires_in", 3600) - 60) * 1000;
        String refresh = tok.optString("refresh_token", "");
        SharedPreferences.Editor ed = prefs().edit()
            .putString("access_enc", encrypt(accessToken))
            .putLong("access_expires_at", accessExpiresAt);
        if (!refresh.isEmpty()) ed.putString("refresh_enc", encrypt(refresh));
        ed.apply();
    }

    private SharedPreferences prefs() {
        return getSharedPreferences(PREFS, MODE_PRIVATE);
    }

    private String storedSecret(String key) {
        try {
            String enc = prefs().getString(key, null);
            return enc == null ? null : decrypt(enc);
        } catch (Exception e) { return null; }
    }

    private void clearPending() {
        pendingVerifier = null; pendingState = null;
        prefs().edit().remove("pending_verifier_enc")
            .remove("pending_state_enc").remove("pending_started_at").apply();
    }

    private void restoreAccessToken() {
        try {
            long exp = prefs().getLong("access_expires_at", 0);
            String at = storedSecret("access_enc");
            if (at != null && System.currentTimeMillis() < exp) {
                accessToken = at; accessExpiresAt = exp;
            }
        } catch (Exception ignored) {}
    }

    private boolean hasSession() {
        return storedRefresh() != null
            || (accessToken != null && System.currentTimeMillis() < accessExpiresAt);
    }

    /* Store the failure so the UI can show it even if the JS promise that
     * started sign-in is gone (activity/page recreation) — never loop. */
    private void authError(int cb, String message) {
        prefs().edit().putString("last_error", message).apply();
        reply(cb, false, message);
        notifyAuthEvent(false, message);
    }

    private void notifyAuthEvent(boolean ok, String message) {
        try {
            JSONObject j = new JSONObject();
            j.put("ok", ok);
            if (message != null) j.put("message", message);
            String js = "window.__androidDriveAuth && window.__androidDriveAuth("
                + JSONObject.quote(j.toString()) + ")";
            runOnUiThread(() -> webView.evaluateJavascript(js, null));
        } catch (Exception ignored) {}
    }

    private static String sha256Hex(String v) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256")
                .digest(v.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) { return ""; }
    }

    private String storedRefresh() {
        return storedSecret("refresh_enc");
    }

    /* silent=true (auto-sync): stored session only — never opens the
     * Google chooser; reports signed-out so the UI stops auto-sync
     * until Ahmed signs in manually once. No last_error/notify. */
    private void silentSignedOut(int cb) {
        try {
            JSONObject j = new JSONObject();
            j.put("ok", false);
            j.put("code", "signed-out");
            j.put("message", "جلسة Drive مش موجودة — دوس تسجيل دخول Drive مرة واحدة");
            replyJson(cb, j);
        } catch (Exception ignored) {}
    }

    private void refreshAccess(int cb, boolean force) {
        refreshAccess(cb, force, false);
    }

    private void refreshAccess(int cb, boolean force, boolean silent) {
        new Thread(() -> {
            try {
                if (!force && accessToken != null
                        && System.currentTimeMillis() < accessExpiresAt) {
                    replyToken(cb); return;
                }
                String refresh = storedRefresh();
                if (refresh == null) {
                    if (silent) silentSignedOut(cb);
                    else runOnUiThread(() -> startSignIn(cb));
                    return;
                }
                JSONObject tok = tokenRequest("grant_type=refresh_token"
                    + "&refresh_token=" + enc(refresh)
                    + "&client_id=" + enc(CLIENT_ID));
                saveTokens(tok);
                replyToken(cb);
            } catch (Exception e) {
                String m = String.valueOf(e.getMessage());
                if (m.contains("invalid_grant")) {
                    prefs().edit().clear().apply();
                    accessToken = null; accessExpiresAt = 0;
                    if (silent) silentSignedOut(cb);
                    else runOnUiThread(() -> startSignIn(cb));
                } else {
                    authError(cb, "الاتصال بـ Drive فشل — التعديلات محفوظة على الجهاز [" + m + "]");
                }
            }
        }).start();
    }

    private void replyToken(int cb) {
        try {
            JSONObject j = new JSONObject();
            j.put("ok", true);
            j.put("accessToken", accessToken);
            j.put("expiresAt", accessExpiresAt);
            replyJson(cb, j);
        } catch (Exception ignored) {}
    }

    private void reply(int cb, boolean ok, String message) {
        try {
            JSONObject j = new JSONObject();
            j.put("ok", ok);
            if (message != null) j.put("message", message);
            replyJson(cb, j);
        } catch (Exception ignored) {}
    }

    private void replyJson(int cb, JSONObject j) {
        if (cb < 0) return;
        String js = "window.__androidDriveCb && window.__androidDriveCb("
            + cb + "," + JSONObject.quote(j.toString()) + ")";
        runOnUiThread(() -> webView.evaluateJavascript(js, null));
    }

    /* AndroidKeyStore AES-GCM wrap for the refresh token. */
    private SecretKey key() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (!ks.containsAlias("drive_refresh")) {
            KeyGenerator kg = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            kg.init(new KeyGenParameterSpec.Builder("drive_refresh",
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build());
            return kg.generateKey();
        }
        return ((KeyStore.SecretKeyEntry) ks.getEntry("drive_refresh", null)).getSecretKey();
    }

    private String encrypt(String plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key());
        byte[] iv = c.getIV();
        byte[] ct = c.doFinal(plain.getBytes(StandardCharsets.UTF_8));
        byte[] all = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, all, 0, iv.length);
        System.arraycopy(ct, 0, all, iv.length, ct.length);
        return Base64.encodeToString(all, Base64.NO_WRAP);
    }

    private String decrypt(String encoded) throws Exception {
        byte[] all = Base64.decode(encoded, Base64.NO_WRAP);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key(),
            new GCMParameterSpec(128, all, 0, 12));
        return new String(c.doFinal(all, 12, all.length - 12), StandardCharsets.UTF_8);
    }

    private static String enc(String v) throws Exception {
        return URLEncoder.encode(v, "UTF-8");
    }
    private static String b64url(byte[] b) {
        return Base64.encodeToString(b,
            Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
    }

    public class DriveBridge {
        @JavascriptInterface
        public void driveSignIn(int cb, String arg) {
            runOnUiThread(() -> {
                if (accessToken != null
                        && System.currentTimeMillis() < accessExpiresAt) replyToken(cb);
                else if (storedRefresh() != null) refreshAccess(cb, false);
                else startSignIn(cb);
            });
        }
        @JavascriptInterface
        public void driveAccessToken(int cb, String arg) {
            boolean silent = arg != null && arg.contains("silent");
            boolean force = "1".equals(arg) || (arg != null && arg.startsWith("force"));
            refreshAccess(cb, force, silent);
        }
        @JavascriptInterface
        public void driveSignOut(int cb, String arg) {
            accessToken = null; accessExpiresAt = 0;
            signInInFlight = false; pendingCb = -1;
            prefs().edit().clear().apply();
            reply(cb, true, null);
        }
        @JavascriptInterface
        public void driveStatus(int cb, String arg) {
            try {
                JSONObject j = new JSONObject();
                j.put("ok", true);
                j.put("signedIn", hasSession());
                j.put("expiresAt", accessExpiresAt);
                String lastError = prefs().getString("last_error", null);
                if (lastError != null) j.put("lastError", lastError);
                replyJson(cb, j);
            } catch (Exception ignored) {}
        }
    }
}
