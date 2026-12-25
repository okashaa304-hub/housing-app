/* Mobile-only login redesign TRIAL (Ahmed, 2026-12-25), modelled on
 * his reference video: soft neumorphic card, central fingerprint in a
 * raised circle, green progress ring, pill fields, step dots, circular
 * proceed button, light/dark toggle.
 *
 * Lamp front screen (Ahmed, 2026-12-25, app13; app14 removes the
 * on-screen drag hint and lit label at his request): opening the app first shows the ORIGINAL lamp intro screen
 * already in the program (#lampIntro + #lampWrap from index.html —
 * same company words, same blue lamp with the yellow frame and the
 * yellow cord/bead, same navy background as his computer screenshot),
 * fitted to the phone portrait. He drags the yellow cord right or
 * left with his finger; the lamp lights up and the screen flips
 * automatically to the fingerprint login below. No flip without
 * dragging the cord. (app12's invented flashlight drawing was
 * rejected by Ahmed and removed.) Everything else (system
 * fingerprint, password, data, sync, computer login) is exactly as
 * app11.
 *
 * REVERSIBLE BY DESIGN: this whole file is the trial. It activates
 * ONLY inside the native Android app (AndroidBio / AndroidDrive /
 * Capacitor bridge present). On browser/PWA/computer it returns
 * immediately and the old login — including the animated man — is
 * completely untouched. To cancel the trial and revert to the old
 * mobile login: set MOBILE_LOGIN_TRIAL=false below (or remove this
 * file + its <script> tag in index.html) and rebuild the APK. No
 * auth, data, password, recovery or sync code is changed here; the
 * existing lUser/lPass/cpLink elements and login() are reused. */
(function () {
  'use strict';
  var MOBILE_LOGIN_TRIAL = true;
  if (!MOBILE_LOGIN_TRIAL) return;
  var isNative = !!(window.AndroidBio || window.AndroidDrive
    || (window.Capacitor && window.Capacitor.isNativePlatform
        && window.Capacitor.isNativePlatform()));
  if (!isNative) return;

  var THEME_KEY = 'mlogin_theme'; /* device-local only, never synced */

  var css = `
  #loginScreen.mlogin{background:#e8edf2 !important;overflow:auto}
  #loginScreen.mlogin::before{display:none !important}
  #loginScreen.mlogin .stage,#loginScreen.mlogin #engStage{display:none !important}
  #loginScreen.mlogin #lampIntro,#loginScreen.mlogin #lampWrap{display:none}
  html.phone #loginScreen.mlogin .login-panel,#loginScreen.mlogin .login-panel{display:block !important;box-sizing:border-box;position:relative !important;
    left:auto !important;top:auto !important;transform:none !important;
    width:min(360px,92vw) !important;max-height:none !important;overflow:visible !important;
    margin:max(20px,4vh) auto 20px !important;padding:26px 26px 22px !important;
    background:rgba(238,242,246,.92) !important;border:none !important;border-radius:34px !important;
    box-shadow:14px 14px 30px rgba(163,177,198,.55),-14px -14px 30px rgba(255,255,255,.95) !important;
    text-align:center;color:#1c2b33}
  #loginScreen.mlogin .lk,#loginScreen.mlogin .login-panel h2,
  #loginScreen.mlogin .login-panel .lbl,#loginScreen.mlogin #pwBoxes,
  #loginScreen.mlogin .appfoot,#loginScreen.mlogin #bioLoginBtn{display:none !important}
  #loginScreen.mlogin .ml-toggle{position:absolute;top:16px;inset-inline-end:16px;width:52px;height:28px;
    border:none;border-radius:999px;background:#e8edf2;cursor:pointer;font-size:14px;color:#0a8a5f;
    box-shadow:inset 3px 3px 7px rgba(163,177,198,.6),inset -3px -3px 7px #fff}
  /* app20: small gear OUTSIDE the fingerprint circle (Ahmed asked
     for it on the login card corner) — change the unified program
     + Drive-vault password from the login screen. */
  #loginScreen.mlogin .ml-gear{position:absolute;top:12px;inset-inline-start:12px;
    width:44px;height:44px;border:none;border-radius:50%;background:#e8edf2;
    cursor:pointer;font-size:21px;line-height:1;color:#22303a;z-index:3;
    box-shadow:5px 5px 12px rgba(163,177,198,.6),-5px -5px 12px #fff}
  #loginScreen.mlogin .ml-biohint{font-size:12.5px;line-height:1.8;color:#7a8a94;
    margin:2px 6px 6px;min-height:18px}
  #loginScreen.mlogin .ml-brand{font-size:17px;padding-inline:56px;line-height:1.5;font-weight:800;color:#123}
  #loginScreen.mlogin .ml-welcome{font-size:24px;font-weight:800;margin-top:14px;color:#14202a}
  #loginScreen.mlogin .ml-sub{font-size:13px;color:#7a8a94;margin:4px 0 16px}
  #loginScreen.mlogin .ml-finger{position:relative;width:132px;height:132px;margin:8px auto 4px;
    border:none;border-radius:50%;background:#eef2f6;cursor:pointer;padding:0;
    box-shadow:9px 9px 20px rgba(163,177,198,.6),-9px -9px 20px #fff}
  #loginScreen.mlogin .ml-finger svg{width:132px;height:132px;display:block}
  #loginScreen.mlogin .ml-ring-bg{fill:none;stroke:rgba(163,177,198,.35);stroke-width:5}
  #loginScreen.mlogin .ml-ring{fill:none;stroke:#0aa06e;stroke-width:5;stroke-linecap:round;
    transform:rotate(-90deg);transform-origin:50% 50%;transition:stroke-dashoffset .45s ease}
  #loginScreen.mlogin .ml-fp{fill:none;stroke:#22303a;stroke-width:2.6;stroke-linecap:round}
  #loginScreen.mlogin .ml-check{fill:none;stroke:#0aa06e;stroke-width:6;stroke-linecap:round;
    stroke-linejoin:round;opacity:0;transition:opacity .25s}
  #loginScreen.mlogin.ml-done .ml-check{opacity:1}
  #loginScreen.mlogin.ml-done .ml-fp{opacity:0}
  #loginScreen.mlogin .ml-finger.ml-waiting .ml-ring{animation:mlPulse 1.1s ease-in-out infinite}
  @keyframes mlPulse{50%{stroke:#19c98d}}
  html.phone #loginScreen.mlogin .login-panel input#lUser,
  html.phone #loginScreen.mlogin .login-panel input#lPass,
  #loginScreen.mlogin .login-panel input#lUser,
  #loginScreen.mlogin .login-panel input#lPass{display:block;width:100% !important;height:52px !important;
    margin:12px 0 !important;padding:0 22px !important;border:none !important;border-radius:999px !important;
    background:#e8edf2 !important;color:#22303a !important;font-size:16px !important;font-weight:700 !important;
    text-align:center;box-shadow:inset 5px 5px 10px rgba(163,177,198,.55),inset -5px -5px 10px #fff !important;
    -webkit-text-fill-color:#22303a !important;box-sizing:border-box}
  #loginScreen.mlogin .login-panel input#lPass{font-weight:400 !important;position:static !important;
    opacity:1 !important;pointer-events:auto !important}
  #loginScreen.mlogin .ml-dots{display:flex;gap:6px;justify-content:center;align-items:center;margin:14px 0 6px}
  #loginScreen.mlogin .ml-dots i{width:7px;height:7px;border-radius:99px;background:#c3ced8;transition:all .3s}
  #loginScreen.mlogin .ml-dots i.on{width:22px;background:#0aa06e}
  html.phone #loginScreen.mlogin .login-panel .btn.b-blue,#loginScreen.mlogin .login-panel .btn.b-blue{width:58px !important;height:58px !important;
    border:none !important;border-radius:50% !important;margin:10px auto 4px !important;padding:0 !important;
    background:#eef2f6 !important;color:#22303a !important;font-size:24px !important;cursor:pointer;
    box-shadow:7px 7px 16px rgba(163,177,198,.6),-7px -7px 16px #fff !important}
  #loginScreen.mlogin #impBtn{font-size:13px !important;margin-top:14px !important;line-height:1.7}
  #loginScreen.mlogin #cpLink{background:none;border:none;color:#0a8a5f;font-size:14px;
    cursor:pointer;margin-top:10px;font-family:inherit}
  #loginScreen.mlogin #lMsg{color:#b00020 !important;text-shadow:none !important;font-size:14px;min-height:20px}
  #loginScreen.mlogin.ml-dark{background:#070b12 !important}
  html.phone #loginScreen.mlogin.ml-dark .login-panel,#loginScreen.mlogin.ml-dark .login-panel{background:rgba(16,22,32,.96) !important;color:#e8f2ee;
    box-shadow:14px 14px 30px rgba(0,0,0,.75),-10px -10px 24px rgba(45,70,90,.28) !important}
  #loginScreen.mlogin.ml-dark .ml-brand,#loginScreen.mlogin.ml-dark .ml-welcome{color:#f2f7f5}
  #loginScreen.mlogin.ml-dark .ml-sub{color:#8fa5ad}
  #loginScreen.mlogin.ml-dark .ml-finger{background:#10161f;
    box-shadow:9px 9px 20px rgba(0,0,0,.8),-8px -8px 18px rgba(45,70,90,.3)}
  #loginScreen.mlogin.ml-dark .ml-ring{stroke:#12d99a}
  #loginScreen.mlogin.ml-dark .ml-fp{stroke:#e8f2ee}
  html.phone #loginScreen.mlogin.ml-dark .login-panel input#lUser,
  html.phone #loginScreen.mlogin.ml-dark .login-panel input#lPass,
  #loginScreen.mlogin.ml-dark .login-panel input#lUser,
  #loginScreen.mlogin.ml-dark .login-panel input#lPass{background:#0c121b !important;color:#e8f2ee !important;
    -webkit-text-fill-color:#e8f2ee !important;
    box-shadow:inset 5px 5px 10px rgba(0,0,0,.8),inset -4px -4px 9px rgba(45,70,90,.3) !important}
  html.phone #loginScreen.mlogin.ml-dark .login-panel .btn.b-blue,#loginScreen.mlogin.ml-dark .login-panel .btn.b-blue{background:#10161f !important;color:#e8f2ee !important;
    box-shadow:7px 7px 16px rgba(0,0,0,.8),-6px -6px 14px rgba(45,70,90,.3) !important}
  #loginScreen.mlogin.ml-dark .ml-gear{background:#10161f;color:#e8f2ee;
    box-shadow:5px 5px 12px rgba(0,0,0,.8),-4px -4px 10px rgba(45,70,90,.3)}
  #loginScreen.mlogin.ml-dark .ml-biohint{color:#8fa5ad}
  #loginScreen.mlogin.ml-dark .ml-toggle{background:#10161f;color:#12d99a;
    box-shadow:inset 3px 3px 7px rgba(0,0,0,.8),inset -3px -3px 7px rgba(45,70,90,.3)}
  /* ---- lamp front screen (app13/app14): the ORIGINAL #lampIntro +
     #lampWrap from index.html, fitted to phone portrait. Shown only
     while the screen carries .ml-lamp (before the cord drag flips
     to the fingerprint login). Same navy, same words, same lamp. */
  #loginScreen.mlogin.ml-lamp{overflow:hidden;
    background:radial-gradient(120% 90% at 50% 0%,#1c3a8c 0%,#0b1a52 55%,#041443 100%) !important;
    transition:background .5s ease}
  #loginScreen.mlogin.ml-lamp.lamp-on{
    background:radial-gradient(120% 100% at 22% 78%,#7a5a10 0%,#3d2f52 34%,#14265e 62%,#041443 100%) !important}
  html.phone #loginScreen.mlogin.ml-lamp .login-panel,
  #loginScreen.mlogin.ml-lamp .login-panel{display:none !important}
  #loginScreen.mlogin.ml-lamp #lampIntro{display:block;position:absolute;z-index:2;
    left:4vw;right:4vw;top:max(16px,env(safe-area-inset-top));width:auto;
    transform:none;max-height:63%;overflow:auto;text-align:center;
    opacity:1;visibility:visible;pointer-events:auto}
  #loginScreen.mlogin.ml-lamp.lamp-on #lampIntro{opacity:1;visibility:visible;
    transform:none}
  #loginScreen.mlogin.ml-lamp #lampIntro .li-co{font-size:28px}
  #loginScreen.mlogin.ml-lamp #lampIntro .li-h{font-size:32px;margin:4px 0 8px}
  #loginScreen.mlogin.ml-lamp #lampIntro p{font-size:14px;line-height:1.85;margin:0 0 8px}
  #loginScreen.mlogin.ml-lamp #lampIntro .li-q{font-size:16.5px;line-height:1.8}
  #loginScreen.mlogin.ml-lamp #lampIntro .li-s{font-size:12.5px;line-height:1.85}
  #loginScreen.mlogin.ml-lamp #lampWrap{display:block;position:absolute;z-index:2;
    left:1vw;bottom:max(8px,env(safe-area-inset-bottom));
    width:min(57vw,242px);aspect-ratio:200/260;opacity:1;visibility:visible}
  #loginScreen.mlogin.ml-lamp.lamp-on #lampWrap{opacity:1;visibility:visible;
    pointer-events:auto}
  /* blue shade with the yellow frame, as in Ahmed's screenshot */
  #loginScreen.mlogin.ml-lamp #lampBtn svg path{fill:#1e4f92}
  #loginScreen.mlogin.ml-lamp #lampBtn svg line:not(#cordLine){stroke:#8fb4e0}
  #loginScreen.mlogin.ml-lamp #cordLine{stroke-width:3.5}
  #loginScreen.mlogin.ml-lamp #cordBead{r:10px}
  #loginScreen.mlogin.ml-lamp #lampCone{left:0;top:0;bottom:auto;
    width:100%;height:100%;opacity:0;clip-path:none;
    background:radial-gradient(circle at 20% 74%,rgba(255,220,130,.6) 0%,
      rgba(255,200,90,.28) 26%,rgba(255,190,70,.08) 48%,transparent 68%)}
  #loginScreen.mlogin.ml-lamp.lamp-on #lampCone{opacity:1}
  #loginScreen.mlogin .login-panel.ml-flip-in{animation:mlFlipIn .45s ease both}
  @keyframes mlFlipIn{from{opacity:0;transform:scale(.96)}to{opacity:1;transform:scale(1)}}
  `;

  function init() {
    var screen = document.getElementById('loginScreen');
    var panel = screen && screen.querySelector('.login-panel');
    var user = document.getElementById('lUser');
    var pass = document.getElementById('lPass');
    if (!screen || !panel || !user || !pass) return;

    var style = document.createElement('style');
    style.id = 'mlogin-css';
    style.textContent = css;
    document.head.appendChild(style);

    screen.classList.add('mlogin', 'show-login');
    try {
      if (localStorage.getItem(THEME_KEY) === 'dark') screen.classList.add('ml-dark');
    } catch (e) {}
    var vid = document.getElementById('loginVideo');
    if (vid && vid.pause) try { vid.pause(); } catch (e) {}

    /* ---- lamp front screen (app13/app14): the ORIGINAL #lampIntro +
       #lampWrap (index.html) show first on mobile, exactly as on
       Ahmed's computer. He drags the yellow cord right or left;
       the lamp lights (lamp-on) and the screen flips automatically
       to the fingerprint login. A plain tap does not flip. The
       original cord handler in index.html (tap toggles the lamp)
       is intercepted in capture phase while .ml-lamp is on, so the
       computer behaviour is untouched and mobile gets drag-only. */
    screen.classList.add('ml-lamp');
    var lampWrap = document.getElementById('lampWrap');
    var lampBtn = document.getElementById('lampBtn');
    var cordLine = document.getElementById('cordLine');
    var cordBead = document.getElementById('cordBead');
    var AX = 132, AY = 64, RX = 132, RY = 150; /* cord anchor / rest */
    var cx = RX, cy = RY, drag = null, flipping = false, raf = 0;
    var DRAG_THRESHOLD = 26; /* px of horizontal movement: easy pull */
    function setCord(x, y) {
      if (cordLine) { cordLine.setAttribute('x2', x); cordLine.setAttribute('y2', y); }
      if (cordBead) { cordBead.setAttribute('cx', x); cordBead.setAttribute('cy', y + 5); }
      cx = x; cy = y;
    }
    function springBack() {
      cancelAnimationFrame(raf);
      (function step() {
        var nx = cx + (RX - cx) * 0.28, ny = cy + (RY - cy) * 0.28;
        if (Math.abs(nx - RX) + Math.abs(ny - RY) < 0.6) { setCord(RX, RY); return; }
        setCord(nx, ny);
        raf = requestAnimationFrame(step);
      })();
    }
    function flipToFinger() {
      if (flipping || !screen.classList.contains('ml-lamp')) return;
      flipping = true;
      drag = null;
      screen.classList.add('lamp-on'); /* lamp lights: cone + bulb + bg */
      setTimeout(function () {
        screen.classList.remove('ml-lamp', 'lamp-on');
        panel.classList.add('ml-flip-in');
        setTimeout(function () { panel.classList.remove('ml-flip-in'); }, 500);
        setCord(RX, RY);
        flipping = false;
      }, 800);
    }
    function lampActive() { return screen.classList.contains('ml-lamp'); }
    if (lampWrap) {
      lampWrap.addEventListener('pointerdown', function (e) {
        if (!lampActive()) return;
        e.preventDefault();
        e.stopPropagation(); /* original tap-toggle must not run here */
        if (flipping) return;
        var r = lampWrap.getBoundingClientRect();
        /* generous grab zone: right ~62% of the lamp (cord + bead) */
        if (e.clientX < r.left + r.width * 0.38) return;
        cancelAnimationFrame(raf);
        drag = { id: e.pointerId, sx: e.clientX, sy: e.clientY };
        try { lampWrap.setPointerCapture(e.pointerId); } catch (err) {}
      }, true);
      lampWrap.addEventListener('pointermove', function (e) {
        if (!lampActive()) return;
        e.preventDefault();
        e.stopPropagation();
        if (!drag || e.pointerId !== drag.id || flipping) return;
        var svg = lampBtn && lampBtn.querySelector('svg');
        if (svg) { /* cord follows his finger, clamped like the original */
          var r = svg.getBoundingClientRect(), k = 200 / r.width;
          var ux = (e.clientX - r.left) * k, uy = (e.clientY - r.top) * k;
          var dx = ux - AX, dy = Math.max(uy - AY, 30);
          var len = Math.hypot(dx, dy), max = 135;
          if (len > max) { dx *= max / len; dy *= max / len; }
          setCord(AX + dx, AY + dy);
        }
        if (Math.abs(e.clientX - drag.sx) >= DRAG_THRESHOLD) flipToFinger();
      }, true);
      function endDrag(e) {
        if (!lampActive()) return;
        e.preventDefault();
        e.stopPropagation();
        if (!drag || e.pointerId !== drag.id) return;
        var pulled = Math.abs(e.clientX - drag.sx) >= DRAG_THRESHOLD;
        drag = null;
        if (pulled) flipToFinger();
        else if (!flipping) springBack(); /* plain tap: no flip */
      }
      lampWrap.addEventListener('pointerup', endDrag, true);
      lampWrap.addEventListener('pointercancel', function (e) {
        if (!lampActive()) return;
        e.stopPropagation();
        drag = null;
        if (!flipping) springBack();
      }, true);
      lampWrap.addEventListener('click', function (e) {
        if (lampActive()) { e.preventDefault(); e.stopPropagation(); }
      }, true);
    }
    /* Re-arm on logout / auto-lock: login screen shown again while
       locked brings the lamp front screen back. The success check
       re-shows the screen while unlocked (ml-done), so it must not
       bring the lamp back. */
    if (window.MutationObserver) {
      var wasHidden = screen.classList.contains('hidden');
      new MutationObserver(function () {
        var hidden = screen.classList.contains('hidden');
        if (wasHidden && !hidden
            && !(typeof VUNLOCKED !== 'undefined' && VUNLOCKED)
            && !screen.classList.contains('ml-done')) {
          screen.classList.remove('lamp-on');
          screen.classList.add('ml-lamp');
          setCord(RX, RY);
        }
        wasHidden = hidden;
      }).observe(screen, { attributes: true, attributeFilter: ['class'] });
    }

    /* Display exactly as Ahmed wrote it; internal FIXED_USER and the
       password/auth flow are untouched (username is never validated). */
    user.value = 'ENG/Ahmed Okasha';
    user.readOnly = true;
    pass.placeholder = 'كلمة السر';

    var CIRC = 2 * Math.PI * 60;
    var head = document.createElement('div');
    head.innerHTML =
      '<button type="button" class="ml-gear" id="mlGear" aria-label="تغيير كلمة السر" title="تغيير كلمة السر">⚙</button>'
      + '<button type="button" class="ml-toggle" id="mlToggle" aria-label="الوضع الليلي / النهاري">☀</button>'
      + '<div class="ml-brand">المهندس لخدمات الإسكان</div>'
      + '<button type="button" class="ml-finger" id="mlFinger" aria-label="الفتح بالبصمة">'
      + '<svg viewBox="0 0 132 132" aria-hidden="true">'
      + '<circle class="ml-ring-bg" cx="66" cy="66" r="60"></circle>'
      + '<circle class="ml-ring" id="mlRing" cx="66" cy="66" r="60" stroke-dasharray="'
      + CIRC.toFixed(1) + '" stroke-dashoffset="' + CIRC.toFixed(1) + '"></circle>'
      + '<g class="ml-fp">'
      + '<path d="M66 44c-11 0-19 8-19 19 0 8 1 15 3 22"></path>'
      + '<path d="M66 53c-6 0-10 5-10 11 0 9 1 17 4 25"></path>'
      + '<path d="M66 62c-2 0-3 2-3 5 0 10 2 19 6 27"></path>'
      + '<path d="M75 63c1 9 0 18-3 27"></path>'
      + '<path d="M84 58c3 10 2 21-2 32"></path>'
      + '<path d="M47 76c-1 6-3 11-6 16"></path>'
      + '</g>'
      + '<path class="ml-check" d="M46 68l14 14 28-30"></path>'
      + '</svg></button>'
      + '<div class="ml-welcome" id="mlWelcome">أهلاً بعودتك</div>'
      + '<div class="ml-sub">سجّل دخولك للمتابعة</div>'
      + '<div class="ml-biohint" id="mlBioHint"></div>';
    panel.insertBefore(head, panel.firstChild);

    var dots = document.createElement('div');
    dots.className = 'ml-dots';
    dots.innerHTML = '<i class="on"></i><i></i><i></i>';
    var loginBtn = panel.querySelector('.btn.b-blue');
    if (loginBtn) {
      loginBtn.textContent = '←';
      loginBtn.setAttribute('aria-label', 'دخول');
      panel.insertBefore(dots, loginBtn);
    }

    var ring = document.getElementById('mlRing');
    var finger = document.getElementById('mlFinger');
    function setProgress(p) {
      p = Math.max(0, Math.min(1, p));
      ring.style.strokeDashoffset = (CIRC * (1 - p)).toFixed(1);
      var idx = p >= 1 ? 2 : (pass.value ? 1 : 0);
      dots.querySelectorAll('i').forEach(function (d, i) {
        d.classList.toggle('on', i === idx);
      });
    }
    function typingProgress() {
      /* fixed username counts as the first step, as in the video */
      setProgress(0.4 + Math.min(pass.value.length, 10) * 0.05);
    }
    pass.addEventListener('input', typingProgress);
    typingProgress();

    document.getElementById('mlGear').onclick = function () {
      if (typeof window.changeLoginFromGear === 'function') {
        window.changeLoginFromGear();
      }
    };
    if (typeof window.__bioRefreshStatus === 'function') {
      window.__bioRefreshStatus(); /* fills #mlBioHint with the state */
    }
    document.getElementById('mlToggle').onclick = function () {
      var dark = screen.classList.toggle('ml-dark');
      this.textContent = dark ? '☾' : '☀';
      try { localStorage.setItem(THEME_KEY, dark ? 'dark' : 'light'); } catch (e) {}
    };
    if (screen.classList.contains('ml-dark')) {
      document.getElementById('mlToggle').textContent = '☾';
    }

    finger.onclick = function () {
      var bio = document.getElementById('bioLoginBtn');
      if (bio) {
        finger.classList.add('ml-waiting');
        setProgress(0.85);
        bio.click(); /* existing biometric unlock; password stays fallback */
        setTimeout(function () { finger.classList.remove('ml-waiting'); }, 4000);
      } else {
        var m = document.getElementById('lMsg');
        if (m) m.textContent = 'البصمة مش مفعّلة لسه — اكتب كلمة السر، وبعد الدخول تقدر تفعّلها';
        pass.focus();
      }
    };

    /* Success check: wrap the existing login() without changing it.
       On success it has already entered; briefly re-show this card
       with the full green ring + check (video's «You're in»), then
       reveal the app. On failure, clear Arabic message stays. */
    if (typeof window.login === 'function' && !window.__mloginWrapped) {
      window.__mloginWrapped = true;
      var origLogin = window.login;
      window.login = async function () {
        finger.classList.add('ml-waiting');
        setProgress(0.92);
        await origLogin();
        finger.classList.remove('ml-waiting');
        if (typeof VUNLOCKED !== 'undefined' && VUNLOCKED) {
          screen.classList.remove('hidden');
          screen.classList.add('ml-done');
          document.getElementById('mlWelcome').textContent = 'تم الدخول ✔';
          setProgress(1);
          setTimeout(function () {
            /* app18: if Ahmed logged out / auto-locked within the
               success-check window, the login screen must stay. */
            if (typeof VUNLOCKED !== 'undefined' && VUNLOCKED) {
              screen.classList.add('hidden');
            }
            screen.classList.remove('ml-done');
            document.getElementById('mlWelcome').textContent = 'أهلاً بعودتك';
            typingProgress();
          }, 750);
        } else {
          typingProgress();
        }
      };
      if (loginBtn) loginBtn.onclick = function () { window.login(); };
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
