/* المهندس لخدمات الإسكان — local storage layer (shared codebase).
 *
 * Replaces the frozen single-file app's "port-boot" embedded-file saving
 * (showSaveFilePicker / save-back-into-HTML) with a per-device local store:
 *
 *   - Key/value vault (vault_v2 envelope, rec_wrap_v1, legacy keys):
 *     IndexedDB `housing_kv_v1`/`kv`, preloaded into an in-memory cache at
 *     boot so the app's synchronous NSLS API keeps working unchanged.
 *     localStorage (prefix `housing:`) is the fallback if IndexedDB is
 *     unavailable or fails.
 *   - Client files: IndexedDB `housing_files_v1`/`f` (window.DBN), exactly
 *     as the frozen app stored them (AES-GCM encrypted with the master key
 *     by ui/app.js; this layer never sees plaintext or keys).
 *
 * Everything stored here is already ciphertext (envelope format unchanged:
 * PBKDF2-SHA-256 210000 iter -> AES-GCM-256 wrapped master key). This layer
 * only persists opaque strings/blobs.
 *
 * Provides the globals ui/app.js expects from port-boot:
 *   NSLS, NSSS, DBN, NSID, window.__EMB (null: no embedded payload),
 *   PORT {ready, dirty, isDirty, save, askExit}.
 */
(function () {
  'use strict';

  var KV_DB = 'housing_kv_v1', KV_STORE = 'kv';
  var LS_PREFIX = 'housing:';
  window.DBN = 'housing_files_v1';   /* client-files DB (app.js idb()) */
  window.NSID = 'local';
  window.__EMB = null;               /* no embedded payload in shared code */

  var cache = {};                    /* key -> string (vault envelope etc.) */
  var pending = 0;                   /* in-flight async writes */
  var idb = null, idbFailed = false, fallbackWarned = false;

  function lsGet(k) { try { return localStorage.getItem(LS_PREFIX + k); } catch (e) { return null; } }
  function lsSet(k, v) { try { localStorage.setItem(LS_PREFIX + k, v); } catch (e) {} }
  function lsDel(k) { try { localStorage.removeItem(LS_PREFIX + k); } catch (e) {} }

  function openKv() {
    return new Promise(function (res, rej) {
      if (!window.indexedDB) return rej(new Error('no indexedDB'));
      var q = indexedDB.open(KV_DB, 1);
      q.onupgradeneeded = function () {
        if (!q.result.objectStoreNames.contains(KV_STORE)) q.result.createObjectStore(KV_STORE);
      };
      q.onsuccess = function () { res(q.result); };
      q.onerror = function () { rej(q.error); };
    });
  }

  function kvReadAll(db) {
    return new Promise(function (res, rej) {
      var out = {}, q = db.transaction(KV_STORE).objectStore(KV_STORE).openCursor();
      q.onsuccess = function () {
        var c = q.result;
        if (c) { out[c.key] = c.value; c.continue(); } else res(out);
      };
      q.onerror = function () { rej(q.error); };
    });
  }

  function kvWrite(op, k, v) {
    if (!idb) { /* localStorage fallback path */
      if (op === 'put') lsSet(k, v); else lsDel(k);
      return;
    }
    pending++; ui();
    try {
      var t = idb.transaction(KV_STORE, 'readwrite'), store = t.objectStore(KV_STORE);
      if (op === 'put') store.put(v, k); else store.delete(k);
      t.oncomplete = function () { pending--; ui(); };
      t.onerror = t.onabort = function () {
        pending--;
        /* never lose the vault silently: mirror to localStorage + warn once */
        if (op === 'put') lsSet(k, v); else lsDel(k);
        if (!fallbackWarned) {
          fallbackWarned = true;
          toast('تعذّر الحفظ في قاعدة بيانات الجهاز — اتحفظت نسخة احتياطية محلية. اعمل «نسخة احتياطية» من شاشة بيانات العملاء.', true);
        }
        ui();
      };
    } catch (e) {
      pending--;
      if (op === 'put') lsSet(k, v); else lsDel(k);
      ui();
    }
  }

  /* Boot: preload the kv cache before the app tries to unlock.
     PORT.ready is awaited by login()/recovery in ui/app.js. */
  var ready = openKv().then(function (db) {
    idb = db;
    return kvReadAll(db);
  }).then(function (all) {
    cache = all || {};
    /* one-time pickup of any localStorage-fallback values */
    ['vault_v2', 'rec_wrap_v1'].forEach(function (k) {
      if (cache[k] == null) { var v = lsGet(k); if (v != null) { cache[k] = v; kvWrite('put', k, v); } }
    });
  }).catch(function () {
    idbFailed = true; idb = null;
    ['vault_v2', 'rec_wrap_v1', 'cust_db_v1', 'cust_auth_v4', 'cust_trash_v1',
     'ad_bar_v1', 'site_links_v1'].forEach(function (k) {
      var v = lsGet(k); if (v != null) cache[k] = v;
    });
  });

  window.NSLS = {
    getItem: function (k) { return k in cache ? cache[k] : null; },
    setItem: function (k, v) { cache[k] = String(v); kvWrite('put', k, cache[k]); },
    removeItem: function (k) { delete cache[k]; kvWrite('delete', k); }
  };

  var memSS = {};
  window.NSSS = {
    getItem: function (k) { try { return sessionStorage.getItem(LS_PREFIX + k); } catch (e) { return k in memSS ? memSS[k] : null; } },
    setItem: function (k, v) { try { sessionStorage.setItem(LS_PREFIX + k, v); } catch (e) { memSS[k] = String(v); } },
    removeItem: function (k) { try { sessionStorage.removeItem(LS_PREFIX + k); } catch (e) { delete memSS[k]; } }
  };

  /* ---- save indicator (same spot/style as the frozen file's save button,
          now reporting local encrypted persistence instead of file saving) */
  var btn = null;
  function toast(t, err) {
    var d = document.getElementById('portToast');
    if (!d) { d = document.createElement('div'); d.id = 'portToast'; document.body.appendChild(d); }
    d.textContent = t; d.className = err ? 'err' : ''; d.style.display = 'block';
    clearTimeout(d._t); d._t = setTimeout(function () { d.style.display = 'none'; }, 7000);
  }
  function ui() {
    if (!btn) return;
    if (pending > 0) { btn.className = 'busy'; btn.textContent = '⏳ جاري الحفظ على الجهاز…'; }
    else { btn.className = 'clean'; btn.textContent = '💾 محفوظ على الجهاز ✔'; }
    btn.title = 'البيانات محفوظة مشفرة على الجهاز ده تلقائياً';
  }
  function mountBtn() {
    var st = document.createElement('style');
    st.textContent =
      '#portBtn{position:fixed;top:8px;left:8px;z-index:60;border:2px solid #111;border-radius:10px;padding:6px 12px;font:700 14px "Segoe UI",Tahoma,Arial,sans-serif;cursor:pointer;box-shadow:0 2px 4px rgba(0,0,0,.35)}' +
      '#portBtn.clean{background:#d6f5df;color:#0b5a25}#portBtn.busy{background:#e3e8f5;color:#345}' +
      '#portToast{display:none;position:fixed;top:54px;left:8px;z-index:70;max-width:min(420px,92vw);background:#0b5a25;color:#fff;border-radius:10px;padding:10px 14px;font:600 14px/1.6 "Segoe UI",Tahoma,Arial,sans-serif;box-shadow:0 3px 8px rgba(0,0,0,.4)}#portToast.err{background:#a30000}';
    document.head.appendChild(st);
    btn = document.createElement('button');
    btn.id = 'portBtn'; btn.type = 'button';
    btn.onclick = function () { window.PORT.save({}); };
    document.body.appendChild(btn); ui();
    setInterval(function () {
      var l = document.getElementById('loginScreen');
      var inLogin = l && !l.classList.contains('hidden');
      btn.style.display = inLogin ? 'none' : 'block';
      document.body.classList.toggle('inlogin', !!inLogin);
      document.querySelectorAll('.pchip').forEach(function (c) {
        var i = c.querySelector('input'); c.classList.toggle('on', !!(i && i.checked));
      });
    }, 700);
  }
  if (document.body) mountBtn();
  else document.addEventListener('DOMContentLoaded', mountBtn);

  window.addEventListener('beforeunload', function (e) {
    if (pending > 0) { e.preventDefault(); e.returnValue = ''; }
  });

  window.PORT = {
    ready: ready,
    /* app.js calls dirty() on every edit; schedulePersist() in app.js does
       the actual encrypted write, this only refreshes the indicator. */
    dirty: function () { ui(); },
    isDirty: function () { return pending > 0; },
    save: function () {
      var flush = (window.__vault && window.__vault.flush)
        ? window.__vault.flush() : Promise.resolve();
      return Promise.resolve(flush).then(function () {
        return new Promise(function (res) {
          (function wait() { pending > 0 ? setTimeout(wait, 60) : res(); })();
        });
      }).then(function () {
        ui(); toast('تم الحفظ المشفر على الجهاز ✔'); return true;
      }).catch(function (err) {
        toast('تعذّر الحفظ: ' + ((err && err.message) || err), true); return false;
      });
    },
    askExit: function (next) {
      window.PORT.save({}).then(function () { if (next) next(); });
    },
    exitSave: function () {}, exitNo: function () {}
  };

  /* PWA: register the service worker when served over HTTPS/localhost.
     In a plain src/ checkout sw.js is absent and this fails silently;
     app/pwa/build.mjs assembles the installable shell. */
  if ('serviceWorker' in navigator && /^https?:$/.test(location.protocol)) {
    window.addEventListener('load', function () {
      navigator.serviceWorker.register('sw.js').catch(function () {});
    });
  }
})();
