/* المهندس لخدمات الإسكان — import of existing encrypted data.
 *
 * Accepts the two formats the frozen single-file app produces:
 *   1. The program file itself (.html): envelope JSON inside
 *      <script id="embedded-data" type="application/json">…</script>
 *   2. Encrypted backup (.json): the envelope object as the whole file
 *      ({v:2, kind:'backup', enc:1, kdf:{salt,iter}, wrapIv, wrapped,
 *        iv, data, rec?})
 *   3. Legacy plaintext envelope ({ls:{key:jsonString}, files:[…]}) —
 *      accepted for migration, re-encrypted on import.
 *
 * Decryption happens in-app with the password Ahmed types here; nothing
 * is sent anywhere. Crypto params are exactly the frozen app's:
 * PBKDF2-SHA-256 (iter from envelope, 210000) -> AES-GCM-256 KEK wraps a
 * random 32-byte master key; body is AES-GCM under the master key.
 * Secret-phrase (الاسم السري) wrap `rec` uses the same KDF and is carried
 * over on import so recovery keeps working.
 *
 * Pure functions (parseEnvelopeText/decryptEnvelope/unwrapWithSecret) are
 * exported for Node tests; the browser UI below only runs in a document.
 */
(function (global) {
  'use strict';

  var te = new TextEncoder(), td = new TextDecoder();
  function b64d(s) {
    var b = atob(s), u = new Uint8Array(b.length);
    for (var i = 0; i < b.length; i++) u[i] = b.charCodeAt(i);
    return u;
  }
  /* identical to ui/app.js normPass / normSecret */
  function normPass(v) {
    return String(v || '').replace(/[٠-٩]/g, function (d) { return d.charCodeAt(0) - 1632; })
      .replace(/[۰-۹]/g, function (d) { return d.charCodeAt(0) - 1776; })
      .replace(/[\s\u200e\u200f]/g, '');
  }
  function normSecret(v) {
    return String(v || '').trim().toLowerCase()
      .replace(/[أإآٱ]/g, 'ا').replace(/ى/g, 'ي').replace(/ة/g, 'ه')
      .replace(/[ً-ٰٟ]/g, '').replace(/\s+/g, ' ');
  }

  function isEnvelope(o) {
    return !!o && typeof o === 'object' &&
      ((o.enc && o.kdf && o.kdf.salt && o.wrapIv && o.wrapped && o.iv && o.data) ||
       (!o.enc && o.ls && typeof o.ls === 'object'));
  }

  /* text -> {env, kind:'backup'|'program-file'} ; throws Arabic Error */
  function parseEnvelopeText(text) {
    var t = String(text || '').trim();
    if (!t) throw new Error('الملف فاضي');
    if (t.charAt(0) === '{') {
      var env;
      try { env = JSON.parse(t); } catch (e) { throw new Error('الملف ده مش نسخة احتياطية صحيحة'); }
      if (!isEnvelope(env)) throw new Error('الملف ده مش نسخة احتياطية من البرنامج');
      return { env: env, kind: 'backup' };
    }
    var m = t.match(/<script[^>]*id="embedded-data"[^>]*>([\s\S]*?)<\/script>/);
    if (!m || !m[1].trim()) throw new Error('مش لاقي بيانات جوه الملف ده — اختار ملف البرنامج اللي فيه بياناتك أو ملف النسخة الاحتياطية');
    var env2;
    try { env2 = JSON.parse(m[1].trim()); } catch (e) { throw new Error('بيانات الملف تالفة أو مش من البرنامج'); }
    if (!isEnvelope(env2)) throw new Error('الملف ده مش ملف البرنامج');
    return { env: env2, kind: 'program-file' };
  }

  function deriveKEK(pass, salt, iter) {
    return global.crypto.subtle.importKey('raw', te.encode(pass), 'PBKDF2', false, ['deriveKey'])
      .then(function (base) {
        return global.crypto.subtle.deriveKey(
          { name: 'PBKDF2', salt: salt, iterations: iter || 210000, hash: 'SHA-256' },
          base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      });
  }
  function aesDec(key, ivB64, dataB64) {
    return global.crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(ivB64) }, key, b64d(dataB64))
      .then(function (pt) { return new Uint8Array(pt); });
  }

  /* env + password -> {plain:{ls,files}, mkRaw} ; rejects on wrong password */
  function decryptEnvelope(env, pass) {
    return deriveKEK(pass, b64d(env.kdf.salt), env.kdf.iter).then(function (kek) {
      return aesDec(kek, env.wrapIv, env.wrapped);
    }).then(function (mkRaw) {
      return global.crypto.subtle.importKey('raw', mkRaw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt'])
        .then(function (mkKey) { return aesDec(mkKey, env.iv, env.data); })
        .then(function (pt) { return { plain: JSON.parse(td.decode(pt)), mkRaw: mkRaw }; });
    });
  }

  /* secret-phrase recovery wrap -> master key bytes; rejects if wrong */
  function unwrapWithSecret(rec, secret) {
    return deriveKEK(normSecret(secret), b64d(rec.kdf.salt), rec.kdf.iter)
      .then(function (kek) { return aesDec(kek, rec.wrapIv, rec.wrapped); });
  }

  function legacyPlain(env) {
    var ls = {};
    Object.keys(env.ls || {}).forEach(function (k) {
      try { ls[k] = JSON.parse(env.ls[k]); } catch (e) {}
    });
    return { ls: ls, files: (env.files || []).map(function (x) {
      return { id: x.id, list: x.list || [] };
    }) };
  }

  var api = {
    parseEnvelopeText: parseEnvelopeText,
    decryptEnvelope: decryptEnvelope,
    unwrapWithSecret: unwrapWithSecret,
    legacyPlain: legacyPlain,
    normPass: normPass,
    normSecret: normSecret,
    isEnvelope: isEnvelope
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.HousingImport = api;

  /* ---------------- browser UI (login screen) ---------------- */
  if (typeof document === 'undefined') return;

  function $(id) { return document.getElementById(id); }
  var pending = null; /* {env, kind} awaiting password */

  function modal(html) { $('modalHost').innerHTML = html; }
  function closeModal() { if (global.closeModal) global.closeModal(); else $('modalHost').innerHTML = ''; }

  function askPassword(parsed) {
    pending = parsed;
    var when = parsed.env.savedAt
      ? new Date(parsed.env.savedAt).toLocaleString('ar-EG') : 'غير معروف';
    var hasLocal = false;
    try { hasLocal = !!global.NSLS.getItem('vault_v2'); } catch (e) {}
    modal('<div class="modal"><div class="box" style="min-width:min(460px,92vw)">'
      + '<b style="font-size:18px;color:var(--navy)">استيراد بياناتك</b>'
      + '<div style="color:#456;font-size:14px;line-height:1.8;margin:8px 0">'
      + (parsed.kind === 'program-file' ? 'ده ملف البرنامج' : 'دي نسخة احتياطية')
      + ' بتاريخ ' + when + '.'
      + (hasLocal ? '<br><b style="color:#b00020">على الجهاز ده بيانات موجودة — الاستيراد هيستبدلها كلها.</b>' : '')
      + '<br>اكتب كلمة سر البرنامج عشان البيانات تتفك وتتحفظ مشفرة على الجهاز ده.</div>'
      + (parsed.env.enc
          ? '<label>كلمة سر البرنامج</label><input id="impPass" type="password" autocomplete="current-password" style="width:100%;height:42px;margin:6px 0;border:1px solid var(--line);border-radius:8px;padding:0 10px;font-size:16px;font-family:inherit">'
          : '<div style="color:#b00020;font-size:14px">الملف ده قديم وبياناته مش مشفرة — هتتشفر على الجهاز بعد الاستيراد. اعمل كلمة سر جديدة (8 على الأقل):</div>'
            + '<label>كلمة سر جديدة</label><input id="impPass" type="password" autocomplete="new-password" style="width:100%;height:42px;margin:6px 0;border:1px solid var(--line);border-radius:8px;padding:0 10px;font-size:16px;font-family:inherit">')
      + '<div id="impMsg" style="color:#c20000;font-weight:700;min-height:22px"></div>'
      + '<div style="display:flex;gap:8px;justify-content:center">'
      + '<button class="btn b-green" id="impOk" style="width:auto;font-size:16px;padding:8px 22px">استيراد</button>'
      + '<button class="btn b-black" id="impNo" style="width:auto;font-size:16px;padding:8px 22px">إلغاء</button></div></div></div>');
    $('impNo').onclick = function () { pending = null; closeModal(); };
    $('impOk').onclick = doImport;
    $('impPass').addEventListener('keydown', function (e) { if (e.key === 'Enter') doImport(); });
    $('impPass').focus();
  }

  function doImport() {
    if (!pending) return;
    var pass = normPass($('impPass').value);
    var msgEl = $('impMsg');
    if (!pass) { msgEl.textContent = 'اكتب كلمة السر'; return; }
    if (!pending.env.enc && pass.length < 8) {
      msgEl.textContent = 'كلمة السر الجديدة لازم 8 حروف أو أرقام على الأقل'; return;
    }
    msgEl.style.color = '#456'; msgEl.textContent = 'جاري فك التشفير…';
    var env = pending.env;
    var work = env.enc
      ? decryptEnvelope(env, pass)
      : Promise.resolve({
          plain: legacyPlain(env),
          mkRaw: global.crypto.getRandomValues(new Uint8Array(32))
        });
    work.then(function (r) {
      var count = ((r.plain.ls || {}).cust_db_v1 || []).length;
      if (!confirm('الملف فيه ' + count + ' عميل. متأكد إنك عايز تستوردهم على الجهاز ده؟')) {
        msgEl.textContent = ''; return;
      }
      pending = null;
      return global.__appImport(r.plain, r.mkRaw, pass, env.rec || null)
        .then(function () { alert('تم استيراد البيانات ✔ (' + count + ' عميل)\nمحفوظة مشفرة على الجهاز، وكلمة السر والاسم السري زي ما هما.'); });
    }).catch(function (e) {
      /* wrong password / corrupt file: clean failure, nothing changed */
      msgEl.style.color = '#c20000';
      msgEl.textContent = env.enc
        ? 'كلمة السر غير صحيحة أو الملف تالف — مفيش حاجة اتغيرت'
        : 'تعذّر الاستيراد: ' + ((e && e.message) || e);
    });
  }

  function mount() {
    var host = $('lMsg');
    if (!host || $('impBtn')) return;
    var wrap = document.createElement('div');
    wrap.style.cssText = 'margin-top:10px;text-align:center';
    wrap.innerHTML =
      '<button type="button" id="impBtn" class="link" style="background:none;border:0;color:#0b3d91;font:700 14px inherit;cursor:pointer;text-decoration:underline">'
      + 'أول مرة على الجهاز ده؟ استورد بياناتك من ملف البرنامج أو نسخة احتياطية</button>'
      + '<input type="file" id="impFile" accept=".html,.htm,.json,text/html,application/json" class="hidden">';
    host.parentNode.insertBefore(wrap, host.nextSibling);
    $('impBtn').onclick = function () { $('impFile').click(); };
    $('impFile').onchange = function (e) {
      var f = e.target.files[0]; e.target.value = '';
      if (!f) return;
      f.text().then(function (text) {
        askPassword(parseEnvelopeText(text));
      }).catch(function (err) {
        $('lMsg').textContent = (err && err.message) || 'تعذّر قراءة الملف';
      });
    };
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mount);
  else mount();
})(typeof window !== 'undefined' ? window : globalThis);
