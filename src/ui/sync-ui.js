(function () {
'use strict';
/* المهندس لخدمات الإسكان — Drive sync UI (PWA / web shell / Windows app).
 *
 * Sign-in: on the web, Google Identity Services token flow with the Web
 * Client ID. In the Windows (Electron) app, the main process runs the
 * desktop installed-app OAuth (system browser + loopback + PKCE) and
 * hands this UI only a short-lived access token via the preload bridge;
 * GIS popups do not work from file:// and are never attempted there.
 * Scope drive.file ONLY. Ahmed signs in himself; no password/secret/code
 * is ever asked for or stored here. Drive only ever sees ciphertext
 * (vault.enc + dated backups) via the tested sync engine.
 *
 * Auto-sync (Ahmed 2026-12-23): after unlock, ~2.5s after any local
 * save/edit/delete (debounced), every 2 minutes while open, on
 * focus/visibility return and on reconnect — but ONLY with an existing
 * Drive session and silently (native silent token fetch / live web
 * token). Auto-sync never opens a sign-in popup/chooser/file picker;
 * with no session the تسجيل دخول Drive button simply stays visible.
 * Conflicts still prompt Ahmed (once per conflict set); the manual
 * مزامنة الآن button stays.
 *
 * Client attachments (IndexedDB files) are NOT synced yet — records
 * and follow-up data sync; files stay on each device until the file
 * sync stage. The UI says so plainly.
 */
/* Classic script (not a module) so the shell boots everywhere; the
 * tested ES modules under ../sync and ../drive load lazily. */
let GoogleDriveAdapter, GOOGLE_OAUTH, DRIVE_SCOPE;
let stampMem, memToVault, applyVaultToMem, ensureMeta;
const SYNC_META_KEY = 'sync_meta_v1';
let modulesReady = null;
function loadModules() {
  if (!modulesReady) {
    const base = document.baseURI;
    modulesReady = Promise.all([
      import(new URL('drive/google.mjs', base).href),
      import(new URL('drive/config.mjs', base).href),
      import(new URL('drive/adapter.mjs', base).href),
      import(new URL('sync/migrate.mjs', base).href),
    ]).then(([g, c, a, m]) => {
      GoogleDriveAdapter = g.GoogleDriveAdapter;
      GOOGLE_OAUTH = c.GOOGLE_OAUTH;
      DRIVE_SCOPE = a.DRIVE_SCOPE;
      stampMem = m.stampMem; memToVault = m.memToVault;
      applyVaultToMem = m.applyVaultToMem; ensureMeta = m.ensureMeta;
    });
  }
  return modulesReady;
}
loadModules().catch(() => { modulesReady = null; });

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"]/g,
  (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

/* Native bridges: Electron preload (Windows) or Android JavascriptInterface.
 * Both expose driveSignIn/driveAccessToken/driveSignOut/driveStatus and hand
 * this UI only a short-lived access token; refresh tokens stay native. */
function androidBridge() {
  const native = window.AndroidDrive;
  if (!native || typeof native.driveSignIn !== 'function') return null;
  let seq = 0;
  const pending = new Map();
  window.__androidDriveCb = (id, json) => {
    const p = pending.get(id);
    if (!p) return;
    pending.delete(id);
    try { p.resolve(JSON.parse(json)); } catch (e) { p.reject(e); }
  };
  const call = (method, arg) => new Promise((resolve, reject) => {
    const id = ++seq;
    pending.set(id, { resolve, reject });
    try { native[method](id, arg === undefined ? '' : String(arg)); }
    catch (e) { pending.delete(id); reject(e); }
    // Hard timeouts (Ahmed 2026-12-23: stuck «جارٍ المزامنة…» over a
    // minute, button disabled). Status/token calls resolve or fail in
    // 20s; browser sign-in gets 150s for Ahmed to complete the chooser,
    // with the signIn() watchdog + native onResume cancel resolving it
    // far sooner in every real path. State always resolves.
    const limit = method === 'driveSignIn' ? 150000 : 20000;
    setTimeout(() => {
      if (pending.delete(id)) {
        const e = new Error('الاتصال بـ Drive أخد وقت طويل ومفيش رد — اتأكد من النت ودوس تسجيل دخول Drive تاني');
        e.code = 'timeout';
        reject(e);
      }
    }, limit);
  });
  return {
    isAndroid: true,
    driveSignIn: () => call('driveSignIn'),
    driveAccessToken: (force, silent) => call('driveAccessToken',
      silent ? (force ? 'force-silent' : 'silent') : (force ? '1' : '')),
    driveSignOut: () => call('driveSignOut'),
    driveStatus: () => call('driveStatus'),
  };
}
const desktopBridge = (window.housingApp && window.housingApp.isElectron
  && typeof window.housingApp.driveSignIn === 'function')
  ? window.housingApp : androidBridge();
let token = null;          // {access_token, expiresAt} memory only
let tokenClient = null;
let gisLoading = null;
let syncing = false;
let signingIn = false;   // one sign-in at a time — extra taps never reopen the chooser
let pendingDrivePassword = ''; // verified only by a successful Drive decrypt
let lastEngine = null;
let status = 'signed-out';    // synced|syncing|waiting|conflict|paused|error|signed-out
let statusNote = '';
/* Auto-sync state. autoAuthBlocked stops every automatic attempt after
 * a silent auth failure until Ahmed signs in / syncs manually once —
 * no popup loops, ever. */
const AUTO_EDIT_DELAY_MS = 2500;
const AUTO_PERIOD_MS = 120000;
const AUTO_MIN_GAP_MS = 30000;
let autoTimer = null;
let autoQueued = false;
let autoAuthBlocked = false;
let lastAutoAttemptAt = 0;
let lastDirtySig = null;
let wasUnlocked = false;
let lastConflictSig = '';
let drivePassPromptShown = false;
let lastSyncOutcome = '';
let lastSyncResult = null;

const LABELS = {
  synced: 'متزامن ✔',
  syncing: 'جارٍ المزامنة…',
  waiting: 'في انتظار المزامنة',
  conflict: 'تعارض — محتاج اختيارك',
  paused: 'حدّث التطبيق الأول',
  error: 'حصلت مشكلة في المزامنة',
  'signed-out': 'مش مسجل دخول Drive',
};

function mem() { return window.__vault && window.__vault.mem(); }
function unlocked() {
  return !!(window.__vault && window.__vault.isUnlocked()
    && $('loginScreen') && $('loginScreen').classList.contains('hidden'));
}
function meta() { const m = mem(); return (m && ensureMeta) ? ensureMeta(m) : null; }
function dirtyCount() {
  const m = mem(); if (!m || !stampMem) return 0;
  stampMem(m);
  return (m[SYNC_META_KEY].dirty || []).length;
}
/* An existing Drive session: a live web token, or a native (Windows/
 * Android) session reported by the bridge (placeholder token whose
 * access token is fetched silently on demand). No session = auto-sync
 * does nothing and the sign-in button stays — never an auto popup. */
function hasSession() {
  return !!(token && (token.access_token || desktopBridge));
}
function tokenValid() {
  return !!(token && token.access_token && Date.now() < token.expiresAt);
}
function dirtySignature(m) {
  const mt = m && m[SYNC_META_KEY];
  if (!mt) return '';
  const versions = {};
  for (const e of Object.values(mt.index || {})) versions[e.uuid] = e.version;
  for (const t of mt.tombstones || []) versions[t.id] = t.version;
  return (mt.dirty || []).map((u) => u + ':' + (versions[u] ?? '?')).sort().join(',');
}
function baselineDirtySig() {
  const m = mem();
  if (m && stampMem) { stampMem(m); lastDirtySig = dirtySignature(m); }
}

function setStatus(next, note = '') {
  status = next; statusNote = note; render();
}

let gisReady = false;
function loadGis() {
  if (window.google && google.accounts && google.accounts.oauth2) {
    gisReady = true;
    return Promise.resolve();
  }
  if (!gisLoading) {
    gisLoading = new Promise((res, rej) => {
      const s = document.createElement('script');
      s.src = 'https://accounts.google.com/gsi/client';
      s.async = true;
      s.onload = () => { gisReady = true; res(); };
      s.onerror = () => {
        gisLoading = null; // allow retry on next click
        const e = new Error('تعذّر تحميل تسجيل دخول Google (accounts.google.com) — اتأكد من النت أو إن مفيش مانع إعلانات بيحجبه');
        e.diag = 'GIS script load failed';
        rej(e);
      };
      document.head.appendChild(s);
    });
  }
  return gisLoading;
}
// Preload GIS + modules at boot so a later click opens the Google
// popup synchronously inside the user gesture; awaiting loads first
// loses the gesture and Edge blocks the popup with no window at all.
if (!desktopBridge) loadGis().catch(() => {}); // GIS is web-only

/** GIS token flow. Must be called from a user gesture for the popup. */
function gisError(err) {
  // Precise, screenshot-friendly diagnostic; no token/secret involved.
  const type = (err && (err.type || err.error)) || 'unknown';
  const msgs = {
    popup_failed_to_open:
      'المتصفح منع نافذة تسجيل دخول Google — اسمح بالنوافذ المنبثقة (Pop-ups) للموقع ده من أيقونة القفل جنب العنوان، وبعدين دوس تسجيل دخول Drive تاني',
    popup_closed: 'قفلت نافذة تسجيل الدخول قبل ما تكمل — دوس تسجيل دخول Drive وحاول تاني',
    access_denied: 'رفضت صلاحية Drive — دوس تسجيل دخول Drive ووافق على الصلاحية عشان المزامنة تشتغل',
    invalid_client: 'إعداد عميل الويب في Google مش مظبوط (invalid_client) — ابعت صورة الشاشة دي لسند',
    unauthorized_client: 'عميل الويب مش مصرّح له بالموقع ده (unauthorized_client) — ابعت صورة الشاشة دي لسند',
    idpiframe_initialization_failed:
      'تسجيل دخول Google ما بدأش — جرّب تسمح بالكوكيز والنوافذ المنبثقة للموقع، وبعدين حاول تاني',
  };
  const e = new Error(msgs[type]
    || `تعذّر تسجيل دخول Drive (${type}) — ابعت صورة الشاشة دي لسند`);
  e.diag = 'GIS ' + type;
  return e;
}

function desktopResult(r) {
  if (r && r.ok && r.accessToken) {
    token = { access_token: r.accessToken, expiresAt: r.expiresAt || (Date.now() + 3600_000) };
    return token.access_token;
  }
  const e = new Error((r && r.message)
    || 'تعذّر تسجيل دخول Drive — حاول تاني، ولو اتكررت ابعت صورة الشاشة دي لسند');
  e.code = (r && r.code) || 'unknown';
  e.diag = 'desktop ' + e.code;
  throw e;
}

async function requestToken(forcePrompt) {
  if (desktopBridge) {
    // System-browser sign-in in the main process (silent refresh when a
    // stored session exists). No GIS popup on desktop, ever.
    return desktopResult(await desktopBridge.driveSignIn());
  }
  // Fast path when preloaded: no awaits before requestAccessToken, so
  // the popup opens inside the click gesture and is not blocked.
  if (!GOOGLE_OAUTH || !gisReady) { await loadModules(); await loadGis(); }
  return new Promise((resolve, reject) => {
    tokenClient = google.accounts.oauth2.initTokenClient({
      client_id: GOOGLE_OAUTH.webClientId,
      scope: DRIVE_SCOPE,
      callback: (resp) => {
        if (resp && resp.access_token) {
          token = {
            access_token: resp.access_token,
            expiresAt: Date.now() + ((resp.expires_in || 3600) - 60) * 1000,
          };
          resolve(token.access_token);
        } else {
          reject(gisError(resp));
        }
      },
      error_callback: (err) => reject(gisError(err)),
    });
    tokenClient.requestAccessToken({ prompt: forcePrompt ? 'consent' : '' });
  });
}

async function getAccessToken(forceRefresh, opts = {}) {
  if (!forceRefresh && tokenValid()) return token.access_token;
  if (desktopBridge) {
    // silent=true: native side refreshes from the stored session only
    // and reports signed-out instead of opening browser/chooser/picker.
    return desktopResult(await desktopBridge.driveAccessToken(!!forceRefresh, !!opts.silent));
  }
  if (opts.silent) {
    // Web: no silent GIS flow without a user gesture — never popup.
    const e = new Error('جلسة Drive خلصت — دوس تسجيل دخول Drive مرة واحدة');
    e.code = 'signed-out';
    throw e;
  }
  return requestToken(!!forceRefresh);
}

async function signIn() {
  if (signingIn) return; // tap again while waiting: do nothing, no loop
  signingIn = true;
  try {
    setStatus('syncing', desktopBridge
      ? 'جارٍ الاتصال بـ Drive — لو فتح المتصفح لتسجيل دخول Google كمّل هناك وارجع للبرنامج…'
      : 'فتح تسجيل دخول Google…');
    if (desktopBridge && desktopBridge.isAndroid) {
      // Watchdog: poll native status while waiting. If the session
      // completed but the JS callback was lost (activity recreation),
      // proceed to sync instead of hanging. If native reports no
      // pending browser sign-in and no session for 20s (stalled token
      // refresh), fail fast with a clear message. Browser-pending
      // waits for Ahmed (native onResume cancels if he returns
      // without completing).
      const startedAt = Date.now();
      let watchdogTimer = null;
      const watchdog = new Promise((resolve) => {
        watchdogTimer = setInterval(async () => {
          try {
            const r = await desktopBridge.driveStatus();
            if (r && r.signedIn) resolve('signed-in');
            else if (r && !r.pendingSignIn && Date.now() - startedAt > 20000) {
              resolve('stuck');
            }
          } catch (e) { /* status poll is best-effort */ }
        }, 4000);
      });
      try {
        const outcome = await Promise.race([
          requestToken(false).then(() => 'token'),
          watchdog,
        ]);
        if (outcome === 'signed-in' && !tokenValid()) {
          token = { access_token: null, expiresAt: 0 };
        } else if (outcome === 'stuck') {
          const e = new Error('الاتصال بـ Drive واقف ومفيش رد — اتأكد من النت ودوس تسجيل دخول Drive تاني');
          e.code = 'timeout';
          throw e;
        }
      } finally {
        if (watchdogTimer) clearInterval(watchdogTimer);
      }
    } else {
      await requestToken(false);
    }
    signingIn = false;
    autoAuthBlocked = false;
    await syncNow(pendingDrivePassword ? { drivePassword: pendingDrivePassword } : {});
  } catch (e) {
    token = null;
    setStatus('signed-out', e.message || String(e));
  } finally {
    signingIn = false;
    render();
  }
}

function signOut() {
  if (desktopBridge) desktopBridge.driveSignOut().catch(() => {});
  else if (token && window.google && google.accounts.oauth2.revoke) {
    try { google.accounts.oauth2.revoke(token.access_token, () => {}); } catch (e) {}
  }
  token = null;
  autoAuthBlocked = false;
  autoQueued = false;
  if (autoTimer) { clearTimeout(autoTimer); autoTimer = null; }
  setStatus('signed-out');
}

/* Android: native side reports a completed/failed browser sign-in even
 * when the JS promise that started it is gone (page/activity recreated
 * while Ahmed was in the Google chooser). Act on it instead of looping
 * back to the account chooser. */
let lastShownAuthError = '';
let rechecking = false;
async function recheckNativeSession() {
  if (!desktopBridge || !desktopBridge.isAndroid || rechecking) return;
  if (tokenValid() || autoAuthBlocked) return;
  if (signingIn || syncing || !unlocked()) return;
  rechecking = true;
  try {
    const r = await desktopBridge.driveStatus();
    if (r && r.ok && r.signedIn) {
      if (!token) token = { access_token: null, expiresAt: r.expiresAt || 0 };
      await syncNow({ auto: true }); // silent token fetch, no chooser
    } else if (r && r.lastError && r.lastError !== lastShownAuthError) {
      lastShownAuthError = r.lastError;
      setStatus('signed-out', r.lastError);
    }
  } catch (e) { /* status check is best-effort */ }
  finally { rechecking = false; }
}
window.__androidDriveAuth = (json) => {
  let r; try { r = JSON.parse(json); } catch (e) { return; }
  if (r && r.ok) {
    // signingIn: the signIn() watchdog polls native status and will
    // proceed within seconds even if the callback was lost.
    if (!signingIn) recheckNativeSession();
  } else if (r && r.message) {
    // Never leave the bar stuck «جارٍ المزامنة…» with a disabled
    // button: surface the failure and re-enable sign-in immediately,
    // even if the pending JS promise never settles.
    signingIn = false;
    lastShownAuthError = r.message;
    setStatus('signed-out', r.message);
    render();
  }
};
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) { recheckNativeSession(); triggerAutoThrottled(); }
});
window.addEventListener('focus', () => {
  recheckNativeSession(); triggerAutoThrottled();
});

/* app19: «بيانات الفون» on the phone, «بيانات الجهاز ده» elsewhere. */
function deviceDataLabel() {
  return (desktopBridge && desktopBridge.isAndroid)
    ? 'بيانات الفون' : 'بيانات الجهاز ده';
}
function deviceDataBaLabel() {
  return (desktopBridge && desktopBridge.isAndroid)
    ? 'ببيانات الفون' : 'ببيانات الجهاز ده';
}

/* Build the sync engine for this device (shared by syncNow and the
 * app19 Drive-vault replacement). Password/master key stay inside
 * window.__vault.createSyncEngine; previousPassword is the pending
 * rotation stash, in memory only. */
async function buildEngine(drivePassword = '', silent = false) {
  await loadModules();
  const m = mem();
  stampMem(m);
  const mt = m[SYNC_META_KEY];
  const drive = new GoogleDriveAdapter({
    clientId: desktopBridge
      ? (desktopBridge.isAndroid ? GOOGLE_OAUTH.androidClientId : GOOGLE_OAUTH.desktopClientId)
      : GOOGLE_OAUTH.webClientId,
    getAccessToken: (force) => getAccessToken(force, { silent }),
  });
  let previousPassword = null;
  try {
    if (window.__vault.pendingRotationPassword) {
      previousPassword = await window.__vault.pendingRotationPassword();
    }
  } catch (e) { previousPassword = null; }
  const engine = await window.__vault.createSyncEngine(drive, {
    deviceId: mt.deviceId,
    vault: memToVault(m),
    baseVersions: mt.baseVersions || {},
    dirty: mt.dirty || [],
    online: navigator.onLine, // hint only — engine always attempts
    passwordOverride: drivePassword || undefined,
    previousPassword: previousPassword || undefined,
  });
  return { engine, m };
}

async function syncNow(opts = {}) {
  const auto = !!opts.auto;
  if (syncing) { if (auto) autoQueued = true; return; }
  if (!unlocked()) return;
  if (auto && autoAuthBlocked) return;
  const drivePassword = opts.drivePassword || '';
  // Never block on navigator.onLine: it false-negatives on some
  // browsers/networks (seen live in Edge 2026-12-22). Always attempt
  // the real Drive sync; only an actual fetch failure means offline.
  // Missing/expired token: sign in first, straight from the click, so
  // the Google popup opens inside the user gesture (a refresh deep in
  // the adapter call stack loses the gesture and gets blocked). On
  // desktop the main process refreshes silently or opens the browser.
  if (!tokenValid()) {
    if (!auto) {
      pendingDrivePassword = drivePassword;
      await signIn();
      return;
    }
    // Auto-sync with no session: do nothing, show the sign-in button.
    // Never open a popup/chooser by itself.
    if (!hasSession()) { render(); return; }
  }
  syncing = true;
  lastSyncOutcome = '';
  if (auto) lastAutoAttemptAt = Date.now();
  setStatus('syncing', auto ? 'مزامنة تلقائية…' : '');
  try {
    if (!tokenValid()) await getAccessToken(false, { silent: true });
    const { engine, m } = await buildEngine(drivePassword, auto);
    lastEngine = engine;
    const result = await engine.sync();
    lastSyncResult = result;
    const state = engine.exportState();
    applyVaultToMem(m, state.vault, {
      baseVersions: state.baseVersions,
      lastSyncAt: state.lastSyncAt,
    });
    window.__vault.applySyncLists(m.cust_db_v1, m.cust_trash_v1);
    await window.__vault.flush();
    if (['synced', 'created', 'conflict'].includes(result.status)
        && window.__vault.clearPendingRotation) {
      /* Remote vault now opens with the current password (rotated or
         already did): the stashed previous password is deleted. */
      try { await window.__vault.clearPendingRotation(); } catch (e) {}
    }
    if (drivePassword && ['synced', 'conflict', 'schema-pause'].includes(result.status)) {
      // The Drive vault decrypted with this password: unify this
      // device's program password on it so future syncs just work.
      // Local records were merged above, never reset or discarded.
      await window.__vault.adoptDrivePassword(drivePassword);
      pendingDrivePassword = '';
      const host = $('modalHost'); if (host) host.innerHTML = '';
    }
    lastSyncOutcome = result.status || 'synced';
    autoAuthBlocked = false;
    if (result.status === 'schema-pause') {
      setStatus('paused', 'في نسخة أحدث على Drive — حدّث التطبيق الأول');
    } else if (result.conflicts && result.conflicts.length) {
      lastSyncOutcome = 'conflict';
      setStatus('conflict', `${result.conflicts.length} عميل اتعدّل على الجهازين`);
      // Prompt Ahmed once per conflict set; periodic auto-sync must
      // not reopen the dialog he already dismissed with «أختار بعدين».
      const sig = result.conflicts.map((c) => c.id).sort().join(',');
      if (sig !== lastConflictSig) { lastConflictSig = sig; showConflicts(result.conflicts); }
    } else if (result.status === 'offline') {
      setStatus('waiting', 'الاتصال بـ Drive فشل — التعديلات محفوظة على الجهاز وهتتزامن بعدين'
        + (result.diag ? ` [${result.diag}]` : ''));
    } else {
      lastConflictSig = '';
      setStatus('synced', state.lastSyncAt
        ? 'آخر مزامنة ' + new Date(state.lastSyncAt).toLocaleTimeString('ar-EG')
        : '');
    }
  } catch (e) {
    lastSyncOutcome = 'error';
    if (auto && e && e.code === 'signed-out') {
      // Session is gone: stop auto-sync until Ahmed signs in manually
      // once. No popup, no retry loop.
      autoAuthBlocked = true;
      token = null;
      setStatus('signed-out',
        'جلسة Drive خلصت — دوس تسجيل دخول Drive مرة واحدة وبعدها المزامنة هتكمل لوحدها');
    } else if (e && e.code === 'DRIVE_OFFLINE') {
      setStatus('waiting', 'الاتصال بـ Drive فشل — التعديلات محفوظة على الجهاز وهتتزامن بعدين'
        + (e.diag ? ` [${e.diag}]` : ''));
    } else if (e && e.code === 'DRIVE_API') {
      setStatus('error', `Drive رد بخطأ ${e.status}${e.reason ? ' (' + e.reason + ')' : ''} — التعديلات محفوظة على الجهاز، ابعت صورة الشاشة دي لسند`);
    } else if (e && e.code === 'WRONG_PASSWORD') {
      lastSyncOutcome = 'wrong-password';
      pendingDrivePassword = '';
      /* app18/app19: during a pending rotation neither the new nor
         the previous phone password opened the Drive vault. Local
         data is untouched. The prompt still shows (once per unlock
         for auto-sync; manual مزامنة الآن always shows it) because
         since app19 it carries the way out Ahmed approved:
         «استبدال خزنة Drive ببيانات الفون» after an explicit
         confirmation — typing a forgotten Drive password is no
         longer the only option, and nothing loops by itself. */
      const rotating = !!(window.__vault.hasPendingRotation
        && window.__vault.hasPendingRotation());
      setStatus('error', rotating
        ? 'خزنة Drive مش بتتفتح لا بكلمة السر الجديدة ولا باللي كانت على الفون — البيانات على الفون زي ما هي والمزامنة واقفة'
        : 'خزنة Drive مش بتتفتح بكلمة سر البرنامج الحالية — البيانات المحلية زي ما هي');
      /* app20: never show the Drive-password/replacement dialog on
         the login screen during a gear password change — it appears
         after Ahmed enters and presses مزامنة الآن. */
      if (window.__gearPasswordChangeSync) {
        /* status text above already explains; no dialog here */
      } else if (!auto || !drivePassPromptShown) {
        drivePassPromptShown = true;
        showDrivePasswordPrompt(drivePassword
          ? 'كلمة سر خزنة Drive اللي كتبتها مش صح — جرّب كلمة السر اللي عملتها أول مرة في المتصفح، أو استبدل خزنة Drive ' + deviceDataBaLabel() + ' من الزر اللي تحت.'
          : (rotating
            ? 'خزنة Drive مش بتتفتح لا بكلمة السر الجديدة ولا باللي كانت على الفون. لو مش متذكر كلمة سرها، استبدلها ' + deviceDataBaLabel() + ' من الزر اللي تحت.'
            : ''));
      }
    } else setStatus('error', (e && e.message) || String(e));
  } finally {
    syncing = false;
    render();
    baselineDirtySig();
    // An edit made during the sync (dirty again after a clean sync)
    // or an auto trigger queued meanwhile runs once more, shortly.
    // Conflict/paused/wrong-password/offline wait for Ahmed, the
    // periodic cycle or reconnect instead of looping.
    const again = autoQueued
      || (lastSyncOutcome === 'synced' && dirtyCount() > 0);
    autoQueued = false;
    if (again && ['synced', ''].includes(lastSyncOutcome)) {
      scheduleAutoSync(1000);
    }
  }
}

/* ---------- auto-sync triggers (Ahmed: «يعمل مزامنة لوحده») ------- */
function scheduleAutoSync(delay = AUTO_EDIT_DELAY_MS) {
  if (autoAuthBlocked) return;
  if (autoTimer) clearTimeout(autoTimer);
  autoTimer = setTimeout(() => { autoTimer = null; autoSync(); }, delay);
}
async function autoSync() {
  if (!unlocked() || signingIn || autoAuthBlocked) return;
  if (syncing) { autoQueued = true; return; }
  if (!hasSession()) { render(); return; } // button stays, no popup
  await syncNow({ auto: true });
}

/* app18: right after a password change, try one silent sync so the
   Drive vault is re-encrypted with the new password immediately.
   Never opens a sign-in popup; with no session / offline the pending
   rotation stays stashed and the next auto-sync completes it. */
window.__syncAfterPasswordChange = async () => {
  if (!unlocked()) return { attempted: false, outcome: 'locked' };
  if (!hasSession()) { render(); return { attempted: false, outcome: 'no-session' }; }
  lastSyncOutcome = '';
  lastSyncResult = null;
  await syncNow({ auto: true });
  return {
    attempted: true,
    outcome: lastSyncOutcome || status || 'pending',
    result: lastSyncResult,
  };
};
/* Focus/visibility/periodic triggers share a minimum gap so returning
 * to the window repeatedly does not hammer Drive. */
function triggerAutoThrottled() {
  if (!unlocked() || document.hidden) return;
  if (Date.now() - lastAutoAttemptAt < AUTO_MIN_GAP_MS) return;
  scheduleAutoSync(600);
}

/* ---------- Drive vault password recovery ----------
 * The Drive vault was encrypted with the program password used when it
 * was first created (browser trial). If this device was set up with a
 * different password, sync cannot decrypt it. Ask for the Drive vault
 * password, verify it by actually decrypting, merge (never reset local
 * data), then unify this device's password on it. */
const normDrivePass = (v) => String(v || '')
  .replace(/[٠-٩]/g, (d) => d.charCodeAt(0) - 1632)
  .replace(/[۰-۹]/g, (d) => d.charCodeAt(0) - 1776)
  .replace(/[\s\u200e\u200f]/g, '');

function showDrivePasswordPrompt(errorMsg = '') {
  const host = $('modalHost');
  if (!host) return;
  host.innerHTML = '<div class="modal"><div class="box" style="min-width:min(520px,95vw);text-align:start">'
    + '<b style="font-size:19px;color:#b00020">كلمة سر خزنة Drive مختلفة</b>'
    + '<div style="color:#345;font-size:15px;line-height:1.9;margin:8px 0">'
    + 'خزنة Drive اتعملت بكلمة سر البرنامج اللي استخدمتها أول مرة في المتصفح، '
    + 'وكلمة سر الجهاز ده مختلفة عنها. اكتب كلمة سر خزنة Drive عشان نفتحها ونزامن. '
    + 'البيانات اللي على الجهاز ده هتندمج معاها ومش هتتمسح، وبعد نجاح المزامنة '
    + 'كلمة سر الجهاز ده هتبقى هي نفس كلمة سر خزنة Drive.</div>'
    + (errorMsg ? `<div style="color:#b00020;font-weight:700;margin:6px 0">${esc(errorMsg)}</div>` : '')
    + '<label>كلمة سر خزنة Drive (بتاعة أول مرة في المتصفح)</label>'
    + '<input id="driveVaultPass" type="password" autocomplete="current-password" '
    + 'style="width:100%;height:44px;margin:6px 0;border:1px solid #b9c4dd;border-radius:8px;padding:0 10px;font-size:17px;font-family:inherit">'
    + '<div style="display:flex;gap:8px;justify-content:center;flex-wrap:wrap;margin-top:10px">'
    + '<button class="btn b-green" style="width:auto;padding:8px 22px;font-size:16px" '
    + 'onclick="window.__syncDrivePasswordSubmit()">افتح خزنة Drive وزامن</button>'
    + '<button class="btn b-black" style="width:auto;padding:8px 22px;font-size:16px" '
    + 'onclick="window.__syncDrivePasswordCancel()">إلغاء</button></div>'
    /* app19: this dialog only opens after the Drive vault failed to
       open with the current (and pending-rotation previous) password,
       which is exactly when replacing it is offered. */
    + '<div style="border-top:1px solid #d5dcef;margin-top:14px;padding-top:12px;text-align:center">'
    + '<div style="color:#345;font-size:14px;line-height:1.8;margin-bottom:8px">'
    + 'مش متذكر كلمة سر خزنة Drive؟ تقدر تخلي ' + deviceDataLabel()
    + ' هي خزنة Drive الجديدة بكلمة سر البرنامج الحالية.</div>'
    + '<button class="btn b-red" style="width:auto;padding:8px 22px;font-size:16px" '
    + 'onclick="window.__syncDriveReplaceAsk()">استبدال خزنة Drive ' + deviceDataBaLabel() + '</button></div>'
    + '</div></div>';
  const input = $('driveVaultPass');
  if (input) {
    input.focus();
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') window.__syncDrivePasswordSubmit();
    });
  }
}

window.__syncDrivePasswordSubmit = async () => {
  const input = $('driveVaultPass');
  const pass = normDrivePass(input && input.value);
  if (!pass) { showDrivePasswordPrompt('اكتب كلمة سر خزنة Drive الأول.'); return; }
  await syncNow({ drivePassword: pass });
};
window.__syncDrivePasswordCancel = () => {
  pendingDrivePassword = '';
  const host = $('modalHost'); if (host) host.innerHTML = '';
};

/* ---------- app19: replace the Drive vault with this device's data --
 * Ahmed approved (2026-12-25): his phone data is complete and becomes
 * the new Drive vault under the current unified password. The old
 * ciphertext is first copied verbatim to a dated «قبل-الاستبدال» file
 * (engine.replaceRemoteVault, verified before the original is
 * touched); the other device's local data is never deleted — it asks
 * for the new password once at its first sync and merges. */
function showDriveReplaceConfirm() {
  const host = $('modalHost');
  if (!host) return;
  host.innerHTML = '<div class="modal"><div class="box" style="min-width:min(520px,95vw);text-align:start">'
    + '<b style="font-size:19px;color:#b00020">استبدال خزنة Drive ' + deviceDataBaLabel() + '؟</b>'
    + '<div style="color:#345;font-size:15px;line-height:1.9;margin:8px 0">'
    + deviceDataLabel() + ' هتبقى هي خزنة Drive الجديدة بكلمة سر البرنامج الحالية الموحدة، '
    + 'والمزامنة هتشتغل بيها على طول.<br>'
    + 'الخزنة القديمة هتتنسخ الأول نسخة احتياطية مؤرخة على Drive زي ما هي قبل أي استبدال، '
    + 'فمفيش حاجة هتضيع.<br>'
    + 'بيانات الجهاز التاني المحلية مش هتتمسح، وهو هيطلب كلمة السر الجديدة مرة واحدة '
    + 'عند أول مزامنة ويدمج بياناته معاها.</div>'
    + '<div style="display:flex;gap:8px;justify-content:center;flex-wrap:wrap;margin-top:10px">'
    + '<button class="btn b-red" style="width:auto;padding:8px 22px;font-size:16px" '
    + 'onclick="window.__syncDriveReplaceNow()">استبدال الآن</button>'
    + '<button class="btn b-black" style="width:auto;padding:8px 22px;font-size:16px" '
    + 'onclick="window.__syncDriveReplaceCancel()">إلغاء</button></div>'
    + '</div></div>';
}
window.__syncDriveReplaceAsk = () => { showDriveReplaceConfirm(); };
window.__syncDriveReplaceCancel = () => {
  // Nothing was written; back to the password prompt so Ahmed can
  // still type the Drive password instead.
  showDrivePasswordPrompt('');
};

function showDriveReplaceDone(ok, text) {
  const host = $('modalHost');
  if (!host) return;
  host.innerHTML = '<div class="modal"><div class="box" style="min-width:min(520px,95vw);text-align:start">'
    + '<b style="font-size:19px;color:' + (ok ? '#0a7a2a' : '#b00020') + '">'
    + (ok ? 'تم الاستبدال ✔' : 'الاستبدال ما تمش') + '</b>'
    + '<div style="color:#345;font-size:15px;line-height:1.9;margin:8px 0">' + esc(text) + '</div>'
    + '<div style="text-align:center;margin-top:10px">'
    + '<button class="btn b-green" style="width:auto;padding:8px 26px;font-size:16px" '
    + 'onclick="document.getElementById(\'modalHost\').innerHTML=\'\'">تمام</button></div>'
    + '</div></div>';
}

window.__syncDriveReplaceNow = async () => {
  if (syncing || signingIn) return;
  if (!unlocked()) return;
  if (!tokenValid()) {
    // Needs a Drive session; sign in first (user gesture), then Ahmed
    // taps مزامنة الآن and the prompt offers replacement again.
    pendingDrivePassword = '';
    await signIn();
    return;
  }
  syncing = true;
  lastSyncOutcome = '';
  setStatus('syncing', 'جارٍ استبدال خزنة Drive ' + deviceDataBaLabel() + '…');
  try {
    const { engine, m } = await buildEngine('');
    lastEngine = engine;
    const result = await engine.replaceRemoteVault();
    lastSyncResult = result;
    const state = engine.exportState();
    applyVaultToMem(m, state.vault, {
      baseVersions: state.baseVersions,
      lastSyncAt: state.lastSyncAt,
    });
    window.__vault.applySyncLists(m.cust_db_v1, m.cust_trash_v1);
    await window.__vault.flush();
    if (window.__vault.clearPendingRotation) {
      try { await window.__vault.clearPendingRotation(); } catch (e) {}
    }
    pendingDrivePassword = '';
    lastSyncOutcome = 'replaced';
    autoAuthBlocked = false;
    lastConflictSig = '';
    setStatus('synced', state.lastSyncAt
      ? 'آخر مزامنة ' + new Date(state.lastSyncAt).toLocaleTimeString('ar-EG')
      : '');
    showDriveReplaceDone(true,
      'تم استبدال خزنة Drive ' + deviceDataBaLabel() + ' ✔ '
      + 'كلمة السر بقت موحدة للبرنامج وخزنة Drive، والمزامنة شغالة بيها. '
      + 'الكمبيوتر هيطلب كلمة السر الجديدة مرة واحدة عند أول مزامنة وبعدها يزامن عادي.');
  } catch (e) {
    lastSyncOutcome = 'error';
    const msg = (e && e.message) || String(e);
    setStatus('error', msg);
    showDriveReplaceDone(false, msg);
  } finally {
    syncing = false;
    render();
    baselineDirtySig();
  }
};

/* ---------- conflict resolution: Ahmed picks, never auto ---------- */
const FIELDS_AR = [
  ['name', 'اسم العميل'], ['phone', 'رقم الهاتف'], ['wa', 'رقم الواتس'],
  ['ad', 'نوع الإعلان'], ['city', 'المحافظة'], ['reg', 'رقم التسجيل'],
  ['paid', 'الدفع'], ['cert', 'الشهادة'], ['follow', 'تاريخ المتابعة'],
  ['email', 'الايميل'], ['reason', 'السبب'],
];
function fmtFollow(v) {
  const m = String(v || '').match(/^(\d{4})-(\d{2})-(\d{2})/);
  return m ? `${m[3]}/${m[2]}/${m[1]}` : String(v || '');
}
function versionCard(title, rec, choice, id) {
  if (!rec) {
    return `<div style="flex:1;min-width:220px;border:1px solid #c9d3ee;border-radius:10px;padding:10px">
      <b>${title}</b><div style="color:#b00020;margin:8px 0">العميل مش موجود في النسخة دي (اتمسح نهائي)</div>
      <button class="btn b-black" style="width:auto;padding:6px 18px;font-size:15px"
        onclick="window.__syncResolve('${id}','${choice}')">اختار النسخة دي</button></div>`;
  }
  const rows = FIELDS_AR.map(([f, label]) => {
    const v = f === 'follow' ? fmtFollow(rec.data[f]) : (rec.data[f] ?? '');
    return `<tr><td style="color:#456;padding:2px 8px;white-space:nowrap">${label}</td>
      <td style="padding:2px 8px;font-weight:700">${esc(v) || '—'}</td></tr>`;
  }).join('');
  return `<div style="flex:1;min-width:220px;border:1px solid #c9d3ee;border-radius:10px;padding:10px">
    <b>${title}</b>${rec.deleted ? ' <span style="color:#b00020">(محذوف)</span>' : ''}
    <table style="margin:6px 0;font-size:14px">${rows}</table>
    <button class="btn b-green" style="width:auto;padding:6px 18px;font-size:15px"
      onclick="window.__syncResolve('${id}','${choice}')">اختار النسخة دي</button></div>`;
}

function showConflicts(conflicts) {
  const host = $('modalHost');
  if (!host) return;
  host.innerHTML = '<div class="modal"><div class="box" style="min-width:min(760px,95vw);text-align:start">'
    + '<b style="font-size:19px;color:#b00020">تعارض في المزامنة — اختار النسخة الصح</b>'
    + '<div style="color:#456;font-size:14px;line-height:1.8;margin:6px 0">'
    + 'العملاء دول اتعدّلوا على الجهاز ده وعلى Drive قبل المزامنة. '
    + 'مفيش حاجة هتتغيّر لحد ما تختار بنفسك لكل عميل.</div>'
    + conflicts.map((c) => '<div style="display:flex;gap:10px;flex-wrap:wrap;margin:10px 0">'
      + versionCard('نسخة الجهاز ده', c.local, 'local', c.id)
      + versionCard('نسخة Drive', c.remote, 'remote', c.id)
      + '</div>').join('')
    + '<div style="text-align:center;margin-top:10px">'
    + '<button class="btn b-black" style="width:auto;padding:6px 22px;font-size:15px" '
    + 'onclick="document.getElementById(\'modalHost\').innerHTML=\'\'">أختار بعدين</button></div>'
    + '</div></div>';
}

window.__syncResolve = async (id, choice) => {
  if (!lastEngine) return;
  try {
    lastEngine.resolveConflict(id, choice);
    const m = mem();
    const state = lastEngine.exportState();
    applyVaultToMem(m, state.vault, { baseVersions: state.baseVersions });
    window.__vault.applySyncLists(m.cust_db_v1, m.cust_trash_v1);
    await window.__vault.flush();
    if (lastEngine.conflicts.length) {
      showConflicts(lastEngine.conflicts);
      setStatus('conflict', `${lastEngine.conflicts.length} عميل لسه محتاج اختيارك`);
    } else {
      $('modalHost').innerHTML = '';
      await syncNow(); // upload the winner / confirm agreement
    }
  } catch (e) {
    setStatus('error', (e && e.message) || String(e));
  }
};

/* ---------- status bar (does not touch the frozen side buttons) --- */
function mount() {
  if ($('syncBar')) return;
  const st = document.createElement('style');
  st.textContent =
    '#syncBar{position:fixed;bottom:8px;left:8px;z-index:60;display:none;align-items:center;gap:8px;'
    + 'background:#fff;border:2px solid #111;border-radius:10px;padding:6px 10px;'
    + 'font:700 14px "Segoe UI",Tahoma,Arial,sans-serif;box-shadow:0 2px 4px rgba(0,0,0,.35);max-width:94vw;flex-wrap:wrap}'
    + '#syncBar button{border:2px solid #222;border-radius:6px;background:linear-gradient(#2e6db4,#17457c);'
    + 'color:#fff;font:700 14px inherit;padding:4px 14px;cursor:pointer}'
    + '#syncBar button:disabled{opacity:.5;cursor:default}'
    + '#syncState{white-space:nowrap}#syncNote{color:#456;font-weight:600;font-size:13px}';
  document.head.appendChild(st);
  const bar = document.createElement('div');
  bar.id = 'syncBar';
  bar.innerHTML = '<span id="syncState"></span><span id="syncNote"></span>'
    + '<button type="button" id="syncSignIn">تسجيل دخول Drive</button>'
    + '<button type="button" id="syncNowBtn">مزامنة الآن</button>'
    + '<button type="button" id="syncOutBtn" title="تسجيل خروج Drive">خروج</button>';
  document.body.appendChild(bar);
  $('syncSignIn').onclick = signIn;
  $('syncNowBtn').onclick = () => syncNow();
  $('syncOutBtn').onclick = signOut;
  render();
}

function render() {
  const bar = $('syncBar');
  if (!bar) return;
  bar.style.display = unlocked() ? 'flex' : 'none';
  if (!unlocked()) return;
  let label = LABELS[status] || status;
  if (status === 'waiting' && token) {
    const d = dirtyCount();
    label = d ? `في انتظار المزامنة (${d} تعديل)` : 'متزامن ✔';
  }
  if (status === 'signed-out') {
    const d = dirtyCount();
    if (d) label += ` — ${d} تعديل مستني`;
  }
  $('syncState').textContent = '☁️ ' + label;
  $('syncNote').textContent = statusNote
    || (token ? 'ملفات العملاء لسه على الجهاز بس' : '');
  $('syncSignIn').style.display = token ? 'none' : '';
  $('syncNowBtn').style.display = token ? '' : 'none';
  $('syncOutBtn').style.display = token ? '' : 'none';
  $('syncNowBtn').disabled = syncing || signingIn;
  $('syncSignIn').disabled = signingIn;
}

/* Offline queue hookup: edits stamp + count as waiting; reconnecting
 * with a live token syncs automatically, otherwise Ahmed taps sync. */
/* Every local persist stamps records; a changed dirty signature means
 * a real save/edit/delete happened, so auto-sync shortly after
 * (debounced — a burst of edits syncs once). Stamps caused by the
 * sync itself only re-baseline, never retrigger. */
window.__syncStamp = (m) => {
  try {
    if (!stampMem) return;
    stampMem(m);
    const sig = dirtySignature(m);
    if (lastDirtySig === null || syncing) { lastDirtySig = sig; return; }
    if (sig !== lastDirtySig) {
      lastDirtySig = sig;
      if (sig && unlocked()) scheduleAutoSync(AUTO_EDIT_DELAY_MS);
    }
  } catch (e) {}
};
window.addEventListener('offline', () => setStatus('waiting')); // hint only; manual sync still attempts
window.addEventListener('online', () => {
  if (hasSession() && unlocked()) scheduleAutoSync(500);
  else setStatus(hasSession() ? 'waiting' : 'signed-out');
});
if (desktopBridge) {
  desktopBridge.driveStatus().then((r) => {
    if (r && r.ok && r.signedIn && !token) {
      // Session exists in the main process; access token fetched lazily
      // on first sync (silent refresh, no browser unless it expired).
      token = { access_token: null, expiresAt: r.expiresAt || 0 };
      setStatus('waiting');
      if (unlocked()) scheduleAutoSync(800);
    } else if (r && r.lastError) {
      lastShownAuthError = r.lastError;
      setStatus('signed-out', r.lastError);
    }
  }).catch(() => {});
}
setInterval(() => {
  render();
  const u = unlocked();
  if (u && !wasUnlocked) {
    // Just unlocked/logged in: sync by itself (session permitting).
    wasUnlocked = true;
    drivePassPromptShown = false;
    scheduleAutoSync(800);
  } else if (!u) wasUnlocked = false;
}, 1500);
/* Periodic auto-sync while the program stays open. */
setInterval(triggerAutoThrottled, AUTO_PERIOD_MS);
/* Pick up a native session completed while the page was recreated
 * (e.g. right after Ahmed unlocks following the browser return). */
setInterval(recheckNativeSession, 5000);
if (document.body) mount();
else document.addEventListener('DOMContentLoaded', mount);

})();
