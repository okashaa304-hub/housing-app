'use strict';
/**
 * Desktop (installed-app) Google OAuth for the Electron main process.
 *
 * Flow: loopback redirect http://127.0.0.1:<ephemeral>/oauth2callback +
 * PKCE S256, opened in the SYSTEM browser (shell.openExternal). Scope is
 * drive.file ONLY. Ahmed signs in himself; no password ever touches this.
 *
 * Client secret policy: NO secret is embedded in code/repo. Google's
 * desktop token exchange usually works with PKCE alone; only if Google
 * demands a secret do we ask Ahmed (Arabic dialog in main.js) to pick the
 * client_secret JSON he downloaded from Google Cloud. It is parsed
 * locally in the main process, stored ONLY encrypted via Electron
 * safeStorage in userData, and never reaches the renderer or GitHub.
 *
 * This module is Electron-free (all platform pieces are injected) so it
 * is unit-testable in plain Node with mocks.
 */
const http = require('node:http');
const crypto = require('node:crypto');

const AUTH_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth';
const TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token';
const DRIVE_SCOPE = 'https://www.googleapis.com/auth/drive.file';
// Public identifier, not a secret (same value as src/drive/config.mjs).
const DESKTOP_CLIENT_ID =
  '1062990595339-mjpqlbqttru5spumbjffcg500ocmtcpc.apps.googleusercontent.com';

class DesktopAuthError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const b64url = (buf) => buf.toString('base64url');

function generateCodeVerifier(randomBytes = crypto.randomBytes) {
  return b64url(randomBytes(64));
}
function codeChallengeS256(verifier) {
  return b64url(crypto.createHash('sha256').update(verifier).digest());
}
function generateState(randomBytes = crypto.randomBytes) {
  return b64url(randomBytes(16));
}

function buildAuthUrl({ clientId = DESKTOP_CLIENT_ID, port, state, codeChallenge }) {
  const u = new URL(AUTH_ENDPOINT);
  u.searchParams.set('client_id', clientId);
  u.searchParams.set('redirect_uri', `http://127.0.0.1:${port}/oauth2callback`);
  u.searchParams.set('response_type', 'code');
  u.searchParams.set('scope', DRIVE_SCOPE);
  u.searchParams.set('access_type', 'offline');
  u.searchParams.set('prompt', 'consent');
  u.searchParams.set('code_challenge', codeChallenge);
  u.searchParams.set('code_challenge_method', 'S256');
  u.searchParams.set('state', state);
  return u.toString();
}

/**
 * Parse the client_secret JSON Ahmed downloaded from Google Cloud
 * ({"installed":{client_id, client_secret, ...}}). Returns only what we
 * need; throws Arabic diagnostics. Never logs the secret.
 */
function parseClientSecretJson(text, expectedClientId = DESKTOP_CLIENT_ID) {
  let data;
  try { data = JSON.parse(text); } catch {
    throw new DesktopAuthError('secret-file-invalid',
      'الملف اللي اخترته مش ملف إعدادات Google الصح — اختار ملف client_secret اللي نزّلته من Google Cloud');
  }
  const node = data && (data.installed || data.web);
  if (!node || !node.client_secret) {
    throw new DesktopAuthError('secret-file-invalid',
      'الملف اللي اخترته مفيهوش مفتاح البرنامج — اختار ملف client_secret اللي نزّلته من Google Cloud');
  }
  if (expectedClientId && node.client_id && node.client_id !== expectedClientId) {
    throw new DesktopAuthError('secret-file-mismatch',
      'الملف ده بتاع عميل تاني غير عميل الويندوز — اختار ملف housing-windows');
  }
  return { clientId: node.client_id || expectedClientId, clientSecret: node.client_secret };
}

function secretRequired(data) {
  const err = String((data && data.error) || '');
  const desc = String((data && data.error_description) || '');
  return err === 'invalid_client' || err === 'unauthorized_client'
    || /client_secret/i.test(desc);
}

async function tokenRequest(params, fetchImpl) {
  const doFetch = fetchImpl || ((...args) => fetch(...args));
  let res;
  try {
    res = await doFetch(TOKEN_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(params).toString(),
    });
  } catch (e) {
    throw new DesktopAuthError('network',
      'الاتصال بـ Google فشل — اتأكد من النت وحاول تاني');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.access_token) {
    const e = new DesktopAuthError(
      secretRequired(data) ? 'secret-required' : 'token-failed',
      `Google رفض إتمام تسجيل الدخول (${data.error || res.status}) — حاول تاني، ولو اتكررت ابعت صورة الشاشة دي لسند`);
    e.googleError = data.error || String(res.status);
    throw e;
  }
  return {
    accessToken: data.access_token,
    refreshToken: data.refresh_token || null,
    expiresAt: Date.now() + (Number(data.expires_in) || 3600) * 1000,
  };
}

const PAGE = (title, body) => `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>${title}</title></head><body style="font-family:Segoe UI,Tahoma,Arial;text-align:center;padding:48px">
<h2>${title}</h2><p>${body}</p></body></html>`;

/**
 * One loopback authorization round: start server on an ephemeral port,
 * open the system browser, wait for the redirect (or timeout/cancel).
 * Resolves {code, redirectUri, codeVerifier}.
 */
function authorizeOnce({ openExternal, clientId = DESKTOP_CLIENT_ID, timeoutMs = 5 * 60_000 }) {
  return new Promise((resolve, reject) => {
    const verifier = generateCodeVerifier();
    const state = generateState();
    let settled = false;
    const server = http.createServer((req, res) => {
      const u = new URL(req.url, 'http://127.0.0.1');
      if (u.pathname !== '/oauth2callback') { res.writeHead(404).end(); return; }
      const done = (fn, page) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(page);
        server.close();
        fn();
      };
      const error = u.searchParams.get('error');
      if (error) {
        return done(() => reject(new DesktopAuthError(
          error === 'access_denied' ? 'access-denied' : 'auth-error',
          error === 'access_denied'
            ? 'رفضت صلاحية Drive — دوس تسجيل دخول Drive ووافق على الصلاحية عشان المزامنة تشتغل'
            : `Google رجّع خطأ (${error}) — حاول تاني`)),
          PAGE('ما تمش تسجيل الدخول', 'ارجع للبرنامج وحاول تاني.'));
      }
      if (u.searchParams.get('state') !== state) {
        return done(() => reject(new DesktopAuthError('state-mismatch',
          'حصلت مشكلة أمان في تسجيل الدخول — حاول تاني')),
          PAGE('ما تمش تسجيل الدخول', 'ارجع للبرنامج وحاول تاني.'));
      }
      const code = u.searchParams.get('code');
      if (!code) {
        return done(() => reject(new DesktopAuthError('no-code',
          'Google ما بعتش رمز تسجيل الدخول — حاول تاني')),
          PAGE('ما تمش تسجيل الدخول', 'ارجع للبرنامج وحاول تاني.'));
      }
      const port = server.address().port;
      done(() => resolve({
        code,
        redirectUri: `http://127.0.0.1:${port}/oauth2callback`,
        codeVerifier: verifier,
      }), PAGE('تم تسجيل الدخول ✔', 'اقفل الصفحة دي وارجع لبرنامج المهندس.'));
    });
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      server.close();
      reject(new DesktopAuthError('timeout',
        'تسجيل الدخول خد وقت طويل وما كملش — دوس تسجيل دخول Drive وحاول تاني'));
    }, timeoutMs);
    server.on('error', (e) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new DesktopAuthError('loopback-failed',
        'البرنامج ما قدرش يفتح منفذ محلي لتسجيل الدخول — اقفل أي برنامج حماية بيمنعه وحاول تاني'));
    });
    server.listen(0, '127.0.0.1', async () => {
      const port = server.address().port;
      const url = buildAuthUrl({ clientId, port, state, codeChallenge: codeChallengeS256(verifier) });
      try {
        await openExternal(url);
      } catch (e) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        server.close();
        reject(new DesktopAuthError('browser-open-failed',
          'ما قدرناش نفتح المتصفح لتسجيل الدخول — اتأكد إن فيه متصفح افتراضي وحاول تاني'));
      }
    });
  });
}

/**
 * Credential store over injected encrypt/decrypt (Electron safeStorage in
 * main.js) + read/write of one opaque blob in userData. Stores
 * {refreshToken, clientSecret?} encrypted; access token stays in memory.
 */
function createCredentialStore({ readBlob, writeBlob, encrypt, decrypt }) {
  return {
    load() {
      try {
        const blob = readBlob();
        if (!blob) return null;
        return JSON.parse(decrypt(blob));
      } catch { return null; }
    },
    save(creds) {
      if (!creds) { writeBlob(null); return; }
      writeBlob(encrypt(JSON.stringify(creds)));
    },
  };
}

class DesktopDriveAuth {
  /**
   * deps: store (createCredentialStore), openExternal(url),
   * pickClientSecret() -> Promise<string|null> file text or null if Ahmed
   * cancels, fetchImpl (tests), timeoutMs (tests).
   */
  constructor(deps) {
    this.store = deps.store;
    this.openExternal = deps.openExternal;
    this.pickClientSecret = deps.pickClientSecret;
    this.fetchImpl = deps.fetchImpl;
    this.timeoutMs = deps.timeoutMs;
    this.clientId = deps.clientId || DESKTOP_CLIENT_ID;
    this.access = null; // {accessToken, expiresAt} memory only
    this.creds = this.store.load(); // {refreshToken, clientSecret?} | null
  }

  status() {
    return {
      signedIn: !!(this.creds && this.creds.refreshToken) || !!this.access,
      expiresAt: this.access ? this.access.expiresAt : 0,
    };
  }

  async #exchange(round, clientSecret) {
    const params = {
      grant_type: 'authorization_code',
      code: round.code,
      redirect_uri: round.redirectUri,
      client_id: this.clientId,
      code_verifier: round.codeVerifier,
    };
    if (clientSecret) params.client_secret = clientSecret;
    return tokenRequest(params, this.fetchImpl);
  }

  async #askSecret() {
    const text = await this.pickClientSecret();
    if (!text) {
      throw new DesktopAuthError('secret-file-cancelled',
        'Google محتاج ملف إعدادات البرنامج عشان يكمل تسجيل الدخول — دوس تسجيل دخول Drive واختار ملف client_secret اللي نزّلته من Google Cloud (ما تبعتوش في الشات أبداً)');
    }
    return parseClientSecretJson(text, this.clientId).clientSecret;
  }

  #adopt(tokens, clientSecret) {
    this.access = { accessToken: tokens.accessToken, expiresAt: tokens.expiresAt };
    this.creds = {
      refreshToken: tokens.refreshToken || (this.creds && this.creds.refreshToken) || null,
      ...(clientSecret || (this.creds && this.creds.clientSecret)
        ? { clientSecret: clientSecret || this.creds.clientSecret } : {}),
    };
    if (this.creds.refreshToken) this.store.save(this.creds);
    return { accessToken: this.access.accessToken, expiresAt: this.access.expiresAt };
  }

  /** Full sign-in: silent refresh if possible, else browser flow. */
  async signIn() {
    if (this.access && Date.now() < this.access.expiresAt - 60_000) {
      return { accessToken: this.access.accessToken, expiresAt: this.access.expiresAt };
    }
    if (this.creds && this.creds.refreshToken) {
      try { return await this.#refresh(); }
      catch (e) { if (e.code !== 'token-failed') throw e; /* fall through to browser */ }
    }
    let secret = (this.creds && this.creds.clientSecret) || null;
    let round = await authorizeOnce({
      openExternal: this.openExternal, clientId: this.clientId, timeoutMs: this.timeoutMs,
    });
    try {
      return this.#adopt(await this.#exchange(round, secret), secret);
    } catch (e) {
      if (e.code !== 'secret-required' || secret) throw e;
    }
    // Google demands the secret and we don't have it: ask Ahmed to pick
    // his downloaded JSON (main-process dialog; never chat/repo).
    secret = await this.#askSecret();
    try {
      return this.#adopt(await this.#exchange(round, secret), secret);
    } catch (e) {
      if (e.googleError !== 'invalid_grant') throw e;
      // The first failed exchange consumed the code: one fresh round,
      // now with the secret ready.
      round = await authorizeOnce({
        openExternal: this.openExternal, clientId: this.clientId, timeoutMs: this.timeoutMs,
      });
      return this.#adopt(await this.#exchange(round, secret), secret);
    }
  }

  async #refresh(silent = false) {
    const params = {
      grant_type: 'refresh_token',
      refresh_token: this.creds.refreshToken,
      client_id: this.clientId,
    };
    if (this.creds.clientSecret) params.client_secret = this.creds.clientSecret;
    try {
      return this.#adopt(await tokenRequest(params, this.fetchImpl), null);
    } catch (e) {
      if (e.code !== 'secret-required' || this.creds.clientSecret) throw e;
      // Silent (auto-sync) refresh must never open the file picker.
      if (silent) {
        throw new DesktopAuthError('signed-out',
          'جلسة Drive محتاجة تسجيل دخول يدوي مرة واحدة — دوس تسجيل دخول Drive');
      }
      const secret = await this.#askSecret();
      params.client_secret = secret;
      return this.#adopt(await tokenRequest(params, this.fetchImpl), secret);
    }
  }

  /** Access token for the renderer; refreshes silently when needed.
   * opts.silent (auto-sync): stored session only — never opens the
   * system browser or the client-secret picker; reports signed-out. */
  async getAccessToken(forceRefresh = false, opts = {}) {
    if (!forceRefresh && this.access && Date.now() < this.access.expiresAt - 60_000) {
      return { accessToken: this.access.accessToken, expiresAt: this.access.expiresAt };
    }
    if (this.creds && this.creds.refreshToken) return this.#refresh(!!opts.silent);
    if (opts.silent) {
      throw new DesktopAuthError('signed-out',
        'جلسة Drive مش موجودة — دوس تسجيل دخول Drive مرة واحدة');
    }
    return this.signIn();
  }

  signOut() {
    this.access = null;
    this.creds = null;
    this.store.save(null);
    return { signedIn: false };
  }
}

module.exports = {
  AUTH_ENDPOINT, TOKEN_ENDPOINT, DRIVE_SCOPE, DESKTOP_CLIENT_ID,
  DesktopAuthError, generateCodeVerifier, codeChallengeS256, generateState,
  buildAuthUrl, parseClientSecretJson, authorizeOnce,
  createCredentialStore, DesktopDriveAuth,
};
