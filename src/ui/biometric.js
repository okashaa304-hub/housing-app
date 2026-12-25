/* الفتح بالبصمة (نسخة الفون بس) — Ahmed 2026-12-23.
   Native side (MainActivity.BioBridge) wraps the vault password with an
   AndroidKeyStore key that needs biometric/device-credential auth for
   every use and dies if fingerprint enrollment changes. Plaintext is
   never stored; password login always remains the fallback. On web /
   Windows there is no AndroidBio bridge, so this file is a no-op. */
(function () {
  'use strict';
  var native = window.AndroidBio;
  if (!native || typeof native.bioStatus !== 'function') return;

  var seq = 0;
  var pending = new Map();
  window.__androidBioCb = function (id, json) {
    var p = pending.get(id);
    if (!p) return;
    pending.delete(id);
    try { p.resolve(JSON.parse(json)); } catch (e) { p.reject(e); }
  };
  function call(method, arg) {
    return new Promise(function (resolve, reject) {
      var id = ++seq;
      pending.set(id, { resolve: resolve, reject: reject });
      try { native[method](id, arg === undefined ? '' : String(arg)); }
      catch (e) { pending.delete(id); reject(e); return; }
      setTimeout(function () {
        if (pending.delete(id)) reject(new Error('البصمة أخدت وقت طويل — اكتب كلمة السر للدخول'));
      }, 120000);
    });
  }

  var status = { available: false, enabled: false };
  var unlocking = false;
  var autoTried = false;

  function refreshStatus() {
    return call('bioStatus').then(function (r) {
      status = { available: !!r.available, enabled: !!r.enabled };
      renderLoginButton();
      renderSettingsLink();
      return status;
    }).catch(function () { return status; });
  }

  function loginVisible() {
    var el = document.getElementById('loginScreen');
    return el && !el.classList.contains('hidden')
      && !(typeof VUNLOCKED !== 'undefined' && VUNLOCKED);
  }

  /* app20: the mobile login card explains fingerprint state in
     plain Arabic instead of failing silently (Ahmed's fingerprint
     unlock died after the app18 password change). */
  function renderBioHint() {
    var hint = document.getElementById('mlBioHint');
    if (!hint) return;
    hint.textContent = status.enabled
      ? 'دوس على البصمة للفتح، أو اكتب كلمة السر'
      : 'الفتح بالبصمة مش مفعّل — اكتب كلمة السر وادخل وبعدها فعّله من «تفعيل الفتح بالبصمة»، أو دوس علامة الترس ⚙ لتغيير كلمة السر وحفظها خلف البصمة';
  }

  function renderLoginButton() {
    renderBioHint();
    var old = document.getElementById('bioLoginBtn');
    if (old) old.remove();
    if (!status.enabled || !loginVisible()) return;
    var panel = document.querySelector('.login-panel');
    if (!panel) return;
    var b = document.createElement('button');
    b.type = 'button';
    b.id = 'bioLoginBtn';
    b.className = 'btn b-green';
    b.textContent = 'فتح بالبصمة';
    b.onclick = function () { bioUnlock(); };
    var cp = document.getElementById('cpLink');
    if (cp && cp.parentNode === panel) panel.insertBefore(b, cp);
    else panel.appendChild(b);
  }

  function renderSettingsLink() {
    var old = document.getElementById('bioSettingsLink');
    if (old) old.remove();
    if (!status.available && !status.enabled) return;
    var anchor = document.querySelector('button.link[onclick="changeLogin()"]');
    if (!anchor || !anchor.parentNode) return;
    var b = document.createElement('button');
    b.type = 'button';
    b.id = 'bioSettingsLink';
    b.className = 'link';
    b.textContent = status.enabled ? 'إلغاء الفتح بالبصمة' : 'تفعيل الفتح بالبصمة';
    b.onclick = function () { toggleFromSettings(); };
    anchor.parentNode.insertBefore(b, anchor.nextSibling);
  }

  function bioUnlock() {
    if (unlocking || !loginVisible()) return;
    unlocking = true;
    var m = document.getElementById('lMsg');
    if (m) m.textContent = 'حط صباعك على البصمة…';
    call('bioUnlock').then(function (r) {
      unlocking = false;
      if (r.ok && r.pass) {
        var input = document.getElementById('lPass');
        input.value = r.pass;
        if (m) m.textContent = '';
        /* app18: mark THIS unlock as fingerprint-proven so the
           password-change dialog may skip the current password.
           login() consumes the flag immediately. */
        window.__bioPendingUnlock = true;
        login();
        input.value = '';
      } else {
        if (m) m.textContent = r.message || 'الفتح بالبصمة ما كملش — اكتب كلمة السر للدخول';
        refreshStatus();
      }
    }).catch(function (e) {
      unlocking = false;
      if (m) m.textContent = e.message || 'الفتح بالبصمة ما كملش — اكتب كلمة السر للدخول';
    });
  }

  function enableWithCurrentPassword(quiet) {
    if (typeof VPASS === 'undefined' || !VPASS) return Promise.resolve(false);
    return call('bioEnable', VPASS).then(function (r) {
      if (r.ok) {
        try { localStorage.removeItem('bio_declined'); } catch (e) {}
        if (!quiet) msg('تم تفعيل الفتح بالبصمة ✔ — المرة الجاية افتح البرنامج وحط صباعك على البصمة', 'ok');
      } else if (!quiet) {
        msg(r.message || 'تفعيل البصمة ما كملش — كلمة السر شغالة زي ما هي', 'err');
      }
      return refreshStatus().then(function () { return !!r.ok; });
    }).catch(function () {
      if (!quiet) msg('تفعيل البصمة ما كملش — كلمة السر شغالة زي ما هي', 'err');
      return false;
    });
  }

  function toggleFromSettings() {
    if (status.enabled) {
      if (!confirm('تلغي الفتح بالبصمة؟ هتدخل بكلمة السر كل مرة.')) return;
      call('bioDisable').then(function () {
        msg('اتلغى الفتح بالبصمة — الدخول بكلمة السر', 'ok');
        refreshStatus();
      }).catch(function () {});
    } else {
      enableWithCurrentPassword();
    }
  }

  function offerEnable() {
    if (!status.available || status.enabled) return;
    try { if (localStorage.getItem('bio_declined')) return; } catch (e) {}
    var host = document.getElementById('modalHost');
    if (!host || host.innerHTML) { setTimeout(offerEnable, 2500); return; }
    host.innerHTML = '<div class="modal"><div class="box" style="min-width:min(460px,92vw);text-align:center">'
      + '<b style="font-size:18px;color:var(--navy)">تفتح البرنامج بالبصمة؟</b>'
      + '<div style="margin:10px 0;color:#345;font-size:15px;line-height:1.9">فعّل الفتح بالبصمة وهتفتح البرنامج بصباعك من غير ما تكتب كلمة السر كل مرة.<br>كلمة السر هتفضل شغالة دايماً كبديل، ولو بصمة الفون اتغيرت الفتح بالبصمة هيتلغي للأمان وتفعّله من جديد.</div>'
      + '<div style="display:flex;gap:8px;justify-content:center;flex-wrap:wrap">'
      + '<button class="btn b-green" style="width:auto;font-size:16px;padding:8px 22px" id="bioOfferYes">تفعيل بالبصمة</button>'
      + '<button class="btn b-black" style="width:auto;font-size:16px;padding:8px 22px" id="bioOfferNo">لاحقاً</button>'
      + '</div></div></div>';
    document.getElementById('bioOfferYes').onclick = function () {
      closeModal();
      enableWithCurrentPassword();
    };
    document.getElementById('bioOfferNo').onclick = function () {
      try { localStorage.setItem('bio_declined', '1'); } catch (e) {}
      closeModal();
    };
  }

  /* Hooks called from app.js (password login / password change). */
  /* app20 gear flow (login screen): save the CURRENT password
     behind the fingerprint on explicit request, whatever the prior
     enrollment state. true = saved, false = cancelled/failed. */
  window.__bioEnableWithCurrentPassword = function () {
    return refreshStatus().then(function () {
      if (!status.available) return false;
      return enableWithCurrentPassword(true);
    }).catch(function () { return false; });
  };
  window.__bioDisableNow = function () {
    return call('bioDisable').then(refreshStatus)
      .then(function () { return true; }).catch(function () { return false; });
  };
  window.__bioRefreshStatus = refreshStatus;
  window.__bioAfterLogin = function () {
    refreshStatus().then(function () { setTimeout(offerEnable, 1600); });
  };
  /* Returns true (re-wrapped with the new password), false (was
     enabled but re-wrap failed/cancelled → disabled for safety), or
     null (fingerprint unlock was not enabled). */
  window.__bioAfterPasswordChange = function () {
    /* app20: a password change re-arms the enable offer — a stale
       «لاحقاً» must not leave fingerprint unlock dead forever. */
    try { localStorage.removeItem('bio_declined'); } catch (e) {}
    return refreshStatus().then(function () {
      if (!status.enabled) return null;
      /* Wrapped copy is the OLD password now: re-wrap with the new one
         (needs one fingerprint confirm), else disable so a stale
         password can never be offered at the login screen. */
      return enableWithCurrentPassword(true).then(function (ok) {
        if (ok) return true;
        return call('bioDisable').then(refreshStatus)
          .then(function () { return false; })
          .catch(function () { return false; });
      });
    }).catch(function () { return null; });
  };

  /* app18: fresh fingerprint confirmation before a password change in
     a fingerprint-unlocked session. Native bioConfirm only proves
     presence — no password is returned, enrollment is never cleared
     on cancel. Fallback (older native): bioUnlock + compare in memory
     only, never shown or logged. */
  window.__bioConfirmForPasswordChange = function () {
    if (typeof native.bioConfirm === 'function') {
      return call('bioConfirm')
        .then(function (r) { return !!r.ok; })
        .catch(function () { return false; });
    }
    return call('bioUnlock').then(function (r) {
      return !!(r.ok && r.pass && typeof VPASS !== 'undefined'
        && r.pass === VPASS);
    }).catch(function () { return false; });
  };

  function init() {
    refreshStatus().then(function () {
      if (status.enabled && loginVisible() && !autoTried) {
        autoTried = true;
        /* app13 sequencing only: the lamp front screen comes first;
           the automatic fingerprint prompt waits until Ahmed drags
           the yellow cord and the fingerprint screen appears.
           Fingerprint behaviour itself is unchanged. */
        (function waitIntro() {
          var scr = document.getElementById('loginScreen');
          if (scr && scr.classList.contains('ml-lamp')) {
            setTimeout(waitIntro, 400);
            return;
          }
          setTimeout(bioUnlock, 500);
        })();
      }
    });
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
  /* Re-show the button after logout / auto-lock returns to login. */
  setInterval(function () {
    if (loginVisible() && status.enabled
        && !document.getElementById('bioLoginBtn')) renderLoginButton();
  }, 2000);
})();
