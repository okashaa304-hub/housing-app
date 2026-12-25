package com.ahmed.housing;

import android.app.Activity;
import android.content.Context;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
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
        webView.addJavascriptInterface(new BioBridge(), "AndroidBio");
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

    private boolean resumed;

    @Override
    protected void onResume() {
        super.onResume();
        resumed = true;
        // Stuck sign-in fix (Ahmed 2026-12-23 00:47 EET «زي ماهي»):
        // back in the app while a browser sign-in is still pending and
        // no redirect arrived (onNewIntent clears signInInFlight first
        // when it does) means Ahmed returned without completing, or the
        // redirect was lost. Resolve the waiting JS promise NOW with a
        // clear Arabic message instead of leaving «جارٍ المزامنة…» and a
        // disabled button until the 5-minute JS timeout. Pending PKCE
        // verifier/state are KEPT, so a late redirect still exchanges
        // and notifyAuthEvent recovers the session automatically.
        if (signInInFlight) {
            new android.os.Handler(android.os.Looper.getMainLooper())
                .postDelayed(() -> {
                    long age = System.currentTimeMillis()
                        - prefs().getLong("pending_started_at", 0);
                    if (resumed && signInInFlight && age > 10000) {
                        signInInFlight = false;
                        int cb = pendingCb; pendingCb = -1;
                        authError(cb, "رجعت للبرنامج من غير ما يكمّل تسجيل دخول Google — دوس تسجيل دخول Drive وكمّل اختيار الحساب والموافقة في المتصفح [تشخيص الرجوع: " + lastReturnDiag() + "]");
                    }
                }, 2000);
        }
    }

    @Override
    protected void onPause() {
        resumed = false;
        super.onPause();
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

    /* Diagnostic (app8): last VIEW return delivered to this activity —
     * scheme/host/path only, NEVER query (code/state). Shown in the
     * failure message + driveStatus so one screenshot is decisive. */
    private String lastReturnDiag() {
        return prefs().getString("last_return", "لا رجوع وصل للبرنامج");
    }

    private void handleOAuthIntent(Intent intent) {
        if (intent == null || intent.getData() == null) return;
        Uri u = intent.getData();
        prefs().edit().putString("last_return",
            u.getScheme() + " host=" + u.getHost() + " path=" + u.getPath()).apply();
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
                authError(cb, "تسجيل دخول Drive فشل عند تأكيد Google — اتأكد من النت وحاول تاني، ولو اتكررت ابعت صورة الشاشة دي لسند [" + diag(e) + "]");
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
                .remove("last_return")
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
        // Hard 15s timeouts: a stalled token exchange/refresh on weak
        // LTE must fail with a message, never hang the sync bar.
        c.setConnectTimeout(15000); c.setReadTimeout(15000);
        try {
            try (OutputStream os = c.getOutputStream()) {
                os.write(body.getBytes(StandardCharsets.UTF_8));
            }
            int code = c.getResponseCode();
            InputStream in = code < 400 ? c.getInputStream() : c.getErrorStream();
            StringBuilder sb = new StringBuilder();
            if (in != null) {
                try (BufferedReader r = new BufferedReader(
                        new InputStreamReader(in, StandardCharsets.UTF_8))) {
                    String line; while ((line = r.readLine()) != null) sb.append(line);
                }
            }
            JSONObject j = sb.length() > 0 ? new JSONObject(sb.toString()) : new JSONObject();
            if (code >= 400) throw new Exception("HTTP " + code + " " + j.optString("error", ""));
            return j;
        } finally {
            c.disconnect();
        }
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

    private static String diag(Exception e) {
        String m = e.getMessage();
        return e.getClass().getSimpleName() + (m != null ? ": " + m : "");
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
                String m = diag(e);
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

    /* ---------------- Biometric unlock (Ahmed 2026-12-23) ----------------
     * The vault password is wrapped (AES-GCM) by an AndroidKeyStore key
     * that requires biometric (or device-credential) authentication for
     * EVERY use and is invalidated when a new fingerprint/face is
     * enrolled. Plaintext is never stored. Password login always stays
     * available as fallback; if biometrics change/are removed, the key
     * dies, we clear the enrollment, and Ahmed re-enables after a
     * normal password login. Separate prefs file: Drive sign-out
     * (prefs().clear()) must never wipe biometric enrollment. */
    private static final String BIO_PREFS = "biometric_unlock";
    private static final String BIO_ALIAS = "biometric_unlock_key";

    private SharedPreferences bioPrefs() {
        return getSharedPreferences(BIO_PREFS, MODE_PRIVATE);
    }

    private boolean bioEnabled() {
        return bioPrefs().getBoolean("enabled", false)
            && bioPrefs().getString("wrapped", null) != null;
    }

    /* BiometricManager result code, or -1 below API 28 (no framework
     * BiometricPrompt). BIOMETRIC_SUCCESS=0 means usable now. */
    private int bioCanAuthenticate() {
        if (Build.VERSION.SDK_INT < 28) return -1;
        try {
            BiometricManager bm = (BiometricManager)
                getSystemService(Context.BIOMETRIC_SERVICE);
            if (bm == null) return -1;
            if (Build.VERSION.SDK_INT >= 30) {
                return bm.canAuthenticate(
                    BiometricManager.Authenticators.BIOMETRIC_STRONG
                    | BiometricManager.Authenticators.DEVICE_CREDENTIAL);
            }
            return bm.canAuthenticate();
        } catch (Exception e) { return -1; }
    }

    private SecretKey bioKey(boolean create) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (create && ks.containsAlias(BIO_ALIAS)) ks.deleteEntry(BIO_ALIAS);
        if (!ks.containsAlias(BIO_ALIAS)) {
            if (!create) return null;
            KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(
                    BIO_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true);
            if (Build.VERSION.SDK_INT >= 30) {
                b.setUserAuthenticationParameters(0,
                    KeyProperties.AUTH_BIOMETRIC_STRONG
                    | KeyProperties.AUTH_DEVICE_CREDENTIAL);
            } else {
                b.setUserAuthenticationValidityDurationSeconds(-1);
            }
            KeyGenerator kg = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            kg.init(b.build());
            return kg.generateKey();
        }
        return ((KeyStore.SecretKeyEntry) ks.getEntry(BIO_ALIAS, null)).getSecretKey();
    }

    private void bioClear() {
        bioPrefs().edit().clear().apply();
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(BIO_ALIAS)) ks.deleteEntry(BIO_ALIAS);
        } catch (Exception ignored) {}
    }

    private BiometricPrompt bioPrompt(String subtitle) {
        return bioPrompt("فتح البرنامج بالبصمة", subtitle);
    }

    private BiometricPrompt bioPrompt(String title, String subtitle) {
        BiometricPrompt.Builder b = new BiometricPrompt.Builder(this)
            .setTitle(title)
            .setSubtitle(subtitle)
            .setDescription("المهندس لخدمات الإسكان — أو استخدم قفل الشاشة، وكلمة السر شغالة دايماً كبديل");
        if (Build.VERSION.SDK_INT >= 30) {
            b.setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_STRONG
                | BiometricManager.Authenticators.DEVICE_CREDENTIAL);
        } else {
            b.setDeviceCredentialAllowed(true);
        }
        return b.build();
    }

    private void bioReply(int cb, boolean ok, String code, String message, String pass) {
        try {
            JSONObject j = new JSONObject();
            j.put("ok", ok);
            if (code != null) j.put("code", code);
            if (message != null) j.put("message", message);
            if (pass != null) j.put("pass", pass);
            String js = "window.__androidBioCb && window.__androidBioCb("
                + cb + "," + JSONObject.quote(j.toString()) + ")";
            runOnUiThread(() -> webView.evaluateJavascript(js, null));
        } catch (Exception ignored) {}
    }

    private String bioErrorMessage(int errCode) {
        switch (errCode) {
            case BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED:
            case BiometricPrompt.BIOMETRIC_ERROR_CANCELED:
                return "اتلغى الفتح بالبصمة — اكتب كلمة السر للدخول";
            case BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT:
            case BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT:
                return "البصمة مقفولة مؤقتاً من كتر المحاولات — اكتب كلمة السر للدخول";
            case BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS:
                return "مفيش بصمة متسجلة على الفون — سجّل بصمتك من إعدادات الفون الأول، أو اكتب كلمة السر";
            case BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT:
            case BiometricPrompt.BIOMETRIC_ERROR_HW_UNAVAILABLE:
                return "البصمة مش متاحة على الجهاز ده دلوقتي — اكتب كلمة السر للدخول";
            default:
                return "الفتح بالبصمة ما كملش — اكتب كلمة السر للدخول";
        }
    }

    private void bioEnable(int cb, String pass) {
        if (Build.VERSION.SDK_INT < 28 || bioCanAuthenticate() != 0) {
            bioReply(cb, false, "unavailable",
                "البصمة مش متاحة أو مش متسجلة على الفون — سجّل بصمتك من إعدادات الفون الأول", null);
            return;
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            /* app20: reuse the existing key instead of deleting it
               before the prompt — cancelling the re-save prompt after
               a password change used to destroy fingerprint unlock
               entirely (Ahmed: «البرنامج ما بيفتحش بالبصمة خالص»).
               Only a permanently invalidated key (fingerprint
               enrollment changed) is recreated. */
            try {
                cipher.init(Cipher.ENCRYPT_MODE, bioKey(false) != null
                    ? bioKey(false) : bioKey(true));
            } catch (KeyPermanentlyInvalidatedException e) {
                cipher.init(Cipher.ENCRYPT_MODE, bioKey(true));
            }
            BiometricPrompt prompt = bioPrompt("أكّد بصمتك لتفعيل الفتح بالبصمة");
            prompt.authenticate(new BiometricPrompt.CryptoObject(cipher),
                new CancellationSignal(), getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(
                            BiometricPrompt.AuthenticationResult result) {
                        try {
                            Cipher c = result.getCryptoObject().getCipher();
                            byte[] iv = c.getIV();
                            byte[] ct = c.doFinal(pass.getBytes(StandardCharsets.UTF_8));
                            bioPrefs().edit()
                                .putBoolean("enabled", true)
                                .putString("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
                                .putString("wrapped", Base64.encodeToString(ct, Base64.NO_WRAP))
                                .apply();
                            bioReply(cb, true, null, null, null);
                        } catch (Exception e) {
                            bioReply(cb, false, "error",
                                "تفعيل البصمة ما كملش — ادخل بكلمة السر وحاول تاني", null);
                        }
                    }
                    @Override
                    public void onAuthenticationError(int errCode, CharSequence errString) {
                        /* app20: cancelling must not clear an existing
                           enrollment; JS decides (stale wrapped copy
                           after a password change is disabled there). */
                        bioReply(cb, false, "cancelled", bioErrorMessage(errCode), null);
                    }
                });
        } catch (Exception e) {
            bioReply(cb, false, "error",
                "تفعيل البصمة ما كملش — ادخل بكلمة السر وحاول تاني", null);
        }
    }

    private void bioUnlock(int cb) {
        if (!bioEnabled()) {
            bioReply(cb, false, "not-enabled",
                "الفتح بالبصمة مش مفعّل — ادخل بكلمة السر وفعّله من جوه البرنامج", null);
            return;
        }
        try {
            byte[] iv = Base64.decode(bioPrefs().getString("iv", ""), Base64.NO_WRAP);
            byte[] ct = Base64.decode(bioPrefs().getString("wrapped", ""), Base64.NO_WRAP);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, bioKey(false),
                new GCMParameterSpec(128, iv));
            BiometricPrompt prompt = bioPrompt("حط صباعك على البصمة لفتح البرنامج");
            prompt.authenticate(new BiometricPrompt.CryptoObject(cipher),
                new CancellationSignal(), getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(
                            BiometricPrompt.AuthenticationResult result) {
                        try {
                            Cipher c = result.getCryptoObject().getCipher();
                            String pass = new String(c.doFinal(ct), StandardCharsets.UTF_8);
                            bioReply(cb, true, null, null, pass);
                        } catch (Exception e) {
                            bioReply(cb, false, "error",
                                "الفتح بالبصمة ما كملش — اكتب كلمة السر للدخول", null);
                        }
                    }
                    @Override
                    public void onAuthenticationError(int errCode, CharSequence errString) {
                        bioReply(cb, false, "cancelled", bioErrorMessage(errCode), null);
                    }
                });
        } catch (KeyPermanentlyInvalidatedException e) {
            // Fingerprint/face enrollment changed: key is dead by design.
            bioClear();
            bioReply(cb, false, "invalidated",
                "بصمة الفون اتغيرت فالفتح بالبصمة اتلغى للأمان — ادخل بكلمة السر وفعّله من جديد", null);
        } catch (Exception e) {
            bioReply(cb, false, "error",
                "الفتح بالبصمة ما كملش — اكتب كلمة السر للدخول", null);
        }
    }

    /* app18: fresh fingerprint confirmation before changing the
       password in a fingerprint-unlocked session (Ahmed forgot the
       password). Proves presence only: no password is returned, the
       wrapped copy is untouched, and cancelling never clears the
       biometric enrollment. */
    private void bioConfirm(int cb) {
        if (Build.VERSION.SDK_INT < 28 || bioCanAuthenticate() != 0) {
            bioReply(cb, false, "unavailable",
                "البصمة مش متاحة أو مش متسجلة على الفون", null);
            return;
        }
        try {
            BiometricPrompt prompt = bioPrompt(
                "تأكيد تغيير كلمة السر",
                "حط صباعك على البصمة لتأكيد تغيير كلمة السر");
            prompt.authenticate(new CancellationSignal(), getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(
                            BiometricPrompt.AuthenticationResult result) {
                        bioReply(cb, true, null, null, null);
                    }
                    @Override
                    public void onAuthenticationError(int errCode, CharSequence errString) {
                        bioReply(cb, false, "cancelled",
                            "البصمة ما اتأكدتش — كلمة السر ما اتغيرتش", null);
                    }
                });
        } catch (Exception e) {
            bioReply(cb, false, "error",
                "البصمة ما اتأكدتش — كلمة السر ما اتغيرتش", null);
        }
    }

    public class BioBridge {
        @JavascriptInterface
        public void bioStatus(int cb, String arg) {
            try {
                JSONObject j = new JSONObject();
                j.put("ok", true);
                j.put("available", bioCanAuthenticate() == 0);
                j.put("enabled", bioEnabled());
                String js = "window.__androidBioCb && window.__androidBioCb("
                    + cb + "," + JSONObject.quote(j.toString()) + ")";
                runOnUiThread(() -> webView.evaluateJavascript(js, null));
            } catch (Exception ignored) {}
        }
        @JavascriptInterface
        public void bioEnable(int cb, String pass) {
            runOnUiThread(() -> MainActivity.this.bioEnable(cb, pass == null ? "" : pass));
        }
        @JavascriptInterface
        public void bioUnlock(int cb, String arg) {
            runOnUiThread(() -> MainActivity.this.bioUnlock(cb));
        }
        @JavascriptInterface
        public void bioDisable(int cb, String arg) {
            bioClear();
            bioReply(cb, true, null, null, null);
        }
        @JavascriptInterface
        public void bioConfirm(int cb, String arg) {
            runOnUiThread(() -> MainActivity.this.bioConfirm(cb));
        }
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
                j.put("pendingSignIn", signInInFlight);
                j.put("expiresAt", accessExpiresAt);
                j.put("lastReturn", lastReturnDiag());
                String lastError = prefs().getString("last_error", null);
                if (lastError != null) j.put("lastError", lastError);
                replyJson(cb, j);
            } catch (Exception ignored) {}
        }
    }
}
