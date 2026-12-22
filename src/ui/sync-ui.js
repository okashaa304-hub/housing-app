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
    setTimeout(() => {
      if (pending.delete(id)) reject(new Error('تسجيل دخول Drive أخد وقت طويل — حاول تاني'));
    }, 5 * 60 * 1000);
  });
  return {
    isAndroid: true,
    driveSignIn: () => call('driveSignIn'),
    driveAccessToken: (force) => call('driveAccessToken', force ? '1' : ''),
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
let lastEngine = null;
let status = 'signed-out';    // synced|syncing|waiting|conflict|paused|error|signed-out
let statusNote = '';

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
  e.diag = 'desktop ' + ((r && r.code) || 'unknown');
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

async function getAccessToken(forceRefresh) {
  if (!forceRefresh && token && token.access_token && Date.now() < token.expiresAt) {
    return token.access_token;
  }
  if (desktopBridge) {
    return desktopResult(await desktopBridge.driveAccessToken(!!forceRefresh));
  }
  return requestToken(!!forceRefresh);
}

async function signIn() {
  try {
    setStatus('syncing', desktopBridge
      ? 'هيفتح المتصفح لتسجيل دخول Google — كمّل هناك وارجع للبرنامج…'
      : 'فتح تسجيل دخول Google…');
    await requestToken(false);
    await syncNow();
  } catch (e) {
    token = null;
    setStatus('signed-out', e.message || String(e));
  }
}

function signOut() {
  if (desktopBridge) desktopBridge.driveSignOut().catch(() => {});
  else if (token && window.google && google.accounts.oauth2.revoke) {
    try { google.accounts.oauth2.revoke(token.access_token, () => {}); } catch (e) {}
  }
  token = null;
  setStatus('signed-out');
}

async function syncNow() {
  if (syncing || !unlocked()) return;
  // Never block on navigator.onLine: it false-negatives on some
  // browsers/networks (seen live in Edge 2026-12-22). Always attempt
  // the real Drive sync; only an actual fetch failure means offline.
  // Missing/expired token: sign in first, straight from the click, so
  // the Google popup opens inside the user gesture (a refresh deep in
  // the adapter call stack loses the gesture and gets blocked). On
  // desktop the main process refreshes silently or opens the browser.
  if (!token || !token.access_token || Date.now() >= token.expiresAt) { await signIn(); return; }
  syncing = true;
  setStatus('syncing');
  try {
    await loadModules();
    const m = mem();
    stampMem(m);
    const mt = m[SYNC_META_KEY];
    const drive = new GoogleDriveAdapter({
      clientId: desktopBridge
        ? (desktopBridge.isAndroid ? GOOGLE_OAUTH.androidClientId : GOOGLE_OAUTH.desktopClientId)
        : GOOGLE_OAUTH.webClientId,
      getAccessToken,
    });
    const engine = await window.__vault.createSyncEngine(drive, {
      deviceId: mt.deviceId,
      vault: memToVault(m),
      baseVersions: mt.baseVersions || {},
      dirty: mt.dirty || [],
      online: navigator.onLine, // hint only — engine always attempts
    });
    lastEngine = engine;
    const result = await engine.sync();
    const state = engine.exportState();
    applyVaultToMem(m, state.vault, {
      baseVersions: state.baseVersions,
      lastSyncAt: state.lastSyncAt,
    });
    window.__vault.applySyncLists(m.cust_db_v1, m.cust_trash_v1);
    await window.__vault.flush();
    if (result.status === 'schema-pause') {
      setStatus('paused', 'في نسخة أحدث على Drive — حدّث التطبيق الأول');
    } else if (result.conflicts && result.conflicts.length) {
      setStatus('conflict', `${result.conflicts.length} عميل اتعدّل على الجهازين`);
      showConflicts(result.conflicts);
    } else if (result.status === 'offline') {
      setStatus('waiting', 'الاتصال بـ Drive فشل — التعديلات محفوظة على الجهاز وهتتزامن بعدين'
        + (result.diag ? ` [${result.diag}]` : ''));
    } else {
      setStatus('synced', state.lastSyncAt
        ? 'آخر مزامنة ' + new Date(state.lastSyncAt).toLocaleTimeString('ar-EG')
        : '');
    }
  } catch (e) {
    if (e && e.code === 'DRIVE_OFFLINE') {
      setStatus('waiting', 'الاتصال بـ Drive فشل — التعديلات محفوظة على الجهاز وهتتزامن بعدين'
        + (e.diag ? ` [${e.diag}]` : ''));
    } else if (e && e.code === 'DRIVE_API') {
      setStatus('error', `Drive رد بخطأ ${e.status}${e.reason ? ' (' + e.reason + ')' : ''} — التعديلات محفوظة على الجهاز، ابعت صورة الشاشة دي لسند`);
    } else if (e && e.code === 'WRONG_PASSWORD') {
      setStatus('error', 'خزنة Drive مش بتتفتح بكلمة سر البرنامج الحالية — البيانات المحلية زي ما هي');
    } else setStatus('error', (e && e.message) || String(e));
  } finally {
    syncing = false;
    render();
  }
}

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
  $('syncNowBtn').onclick = syncNow;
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
  $('syncNowBtn').disabled = syncing;
}

/* Offline queue hookup: edits stamp + count as waiting; reconnecting
 * with a live token syncs automatically, otherwise Ahmed taps sync. */
window.__syncStamp = (m) => { try { if (stampMem) stampMem(m); } catch (e) {} };
window.addEventListener('offline', () => setStatus('waiting')); // hint only; manual sync still attempts
window.addEventListener('online', () => {
  if (token && unlocked()) syncNow();
  else setStatus(token ? 'waiting' : 'signed-out');
});
if (desktopBridge) {
  desktopBridge.driveStatus().then((r) => {
    if (r && r.ok && r.signedIn && !token) {
      // Session exists in the main process; access token fetched lazily
      // on first sync (silent refresh, no browser unless it expired).
      token = { access_token: null, expiresAt: r.expiresAt || 0 };
      setStatus('waiting');
    }
  }).catch(() => {});
}
setInterval(render, 1500);
if (document.body) mount();
else document.addEventListener('DOMContentLoaded', mount);

})();
