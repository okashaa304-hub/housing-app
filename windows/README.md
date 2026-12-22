# برنامج الويندوز — المهندس لخدمات الإسكان (Electron)

## ملخص لأحمد

ده هيكل برنامج الويندوز اللي هيتثبّت على جهازك بأيقونة على سطح المكتب،
زي أي برنامج عادي. لسه هيكل بس: الواجهة الحقيقية بتتنقل دلوقتي من نسختك
الحالية، ولما تجهز هتحل محل الصفحة التجريبية اللي جوه الهيكل ده.

**المهم تعرفه:**

- الهيكل ده فيه **كود بس، مفيهوش أي بيانات عملاء**، ولا النسخة المشفرة
  بتاعتك. بياناتك هتوصل للبرنامج بعدين من جوه البرنامج نفسه (استيراد
  النسخة الاحتياطية المشفرة بكلمة سرك)، ومش هتطلع بره أجهزتك غير مشفرة
  على درايف بتاعك زي ما اتفقنا.
- عشان نصنع ملف التثبيت (`.exe`) محتاجين حساب **GitHub** ومستودع (repo)
  خاص بيك نحط فيه الكود. **مش هنعمل أي حساب ولا هنرفع أي حاجة غير لما
  توافق أنت** ونعملها مع بعض خطوة خطوة. المستودع الخاص (private) هو
  الاختيار الأسلم، حتى لو الكود نفسه مفيهوش بيانات.
- أول مرة تشغّل ملف التثبيت، الويندوز هيطلعلك تحذير أزرق اسمه
  **SmartScreen** بيقول إن البرنامج من ناشر غير معروف. ده طبيعي ومتوقع:
  لأن البرنامج مش موقّع بشهادة رقمية مدفوعة (شهادات التوقيع غالية
  ومش محتاجينها لبرنامجك الشخصي). الحل: دوس «More info» وبعدين
  «Run anyway». التحذير ده بيظهر أول مرة بس لكل نسخة جديدة.
- الطباعة هتفضل زي ما أنت متعود عليها بالظبط: معاينة قبل الطباعة،
  ورقة A4 بالطول، وتحديد الصفوف بالماوس. دي قائمة التحقق تحت، وهنراجعها
  مع بعض على جهازك قبل ما نعتمد النسخة.
- لما نعدّل البرنامج بعدين، هيظهرلك شريط فوق بيقول **«فيه تحديث جديد»**
  بدل ما تبعت ملفات رايحة جاية. طريقة التحديث نفسها لسه هنقررها مع بعض
  (تحميل يدوي بسيط ولا تحديث تلقائي).

**الخطوة الجاية واقفة عليك:** توافق نعمل حساب/مستودع GitHub خاص
ونرفع الكود (من غير أي بيانات) عشان يطلع أول ملف تثبيت تجريبي؟

---

## Technical notes

### Layout

```
windows/
  package.json          electron + electron-builder (devDeps), NSIS config
  main.js               secure Electron main: single instance, Arabic menu,
                        print-with-preview IPC, update-banner stub
  preload.js            minimal contextBridge: housingApp.{platform,
                        appVersion, print, onUpdateAvailable}
  www/index.html        DUMMY Arabic placeholder (no client data).
                        Swap point: scripts/copy-shell.mjs copies ../src/
                        over www/ at build time once ../src/index.html
                        exists; dev `npm start` loads ../src directly.
  scripts/copy-shell.mjs  build-time UI swap (see above)
  assets/icon.png|ico   placeholder icon (teal house), 512px + multi-size
                        ICO. Replace both files with final artwork, keep
                        names; ICO should keep ≥256px entry for NSIS.
  build-windows.yml     GitHub Actions workflow, READY TO COPY to repo
                        root .github/workflows/build-windows.yml
  .gitignore            node_modules/, dist/, *.exe
```

### Build routes

1. **GitHub Actions (recommended, per `../docs/BUILD.md`)**: push code to
   Ahmed's repo (private recommended), workflow on `windows-latest`
   installs Node 22 + deps, syntax-checks, runs `npm run dist`
   (electron-builder NSIS x64), uploads `HousingApp-Setup-<version>.exe`
   as a 30-day artifact. Trigger: manual `workflow_dispatch`, `v*` tags,
   or pushes touching `windows/**` / `src/**`. The workflow includes a
   guard step that fails the build if frozen/payload files
   (`frozen-final*`, `housing-customers*`) ever enter the repo.
   Private-repo Actions minutes are limited on the free tier; this build
   is a few minutes, so normal use fits. Public repo = unlimited minutes
   but world-readable code (still zero client data) — Ahmed's call,
   default private.
2. **Local on Ahmed's Windows PC**: install Node 22 LTS, then in
   `windows/`: `npm install`, `npm run dist` → `dist/*.exe`.
   `npm start` runs the app in dev mode for quick checks.
3. **This Linux VM**: not attempted — NSIS + icon stamping need Wine
   (not installed). Don't promise it; route 1 exists for this reason.

Installer config (`package.json` → `build`): `appId: com.ahmed.housing`
(matches Android package), Arabic `productName`/shortcut name, ASCII
artifact filename (avoids encoding issues in downloads), assisted NSIS
installer (`oneClick: false`, choose install dir), desktop + Start-menu
shortcuts, per-user install (no admin prompt), and
`deleteAppDataOnUninstall: false` so uninstalling never wipes the local
encrypted store.

### Signing / SmartScreen (honest version)

The `.exe` is **unsigned**: no code-signing certificate (paid, yearly).
Windows SmartScreen will warn «Windows protected your PC» on first run of
each new version; Ahmed clicks *More info → Run anyway*. Some antivirus
tools may also scan it longer than signed software. This does not mean
the file is unsafe — it means Windows can't verify a publisher identity.
If that ever becomes a real problem, options are a paid OV/EV certificate
or Microsoft Store distribution; neither is needed for a personal app.
Never tell Ahmed to disable SmartScreen/antivirus globally.

### Print parity checklist (vs frozen app — verify on Ahmed's PC)

Owned by shared-UI print CSS + `main.js` print call; check each item on
the first real build before calling it done:

- [ ] A4, **portrait only** — no landscape option leaking in
- [ ] Preview/dialog appears before printing (`silent: false`); cancel works
- [ ] Mouse drag-select of rows works; default selection = none
- [ ] Single uniform 2px page frame near paper edge; 2px table frame;
      no extra bottom line
- [ ] «تاريخ المتابعة» column present on both sheets, DD/MM/YYYY
- [ ] Arabic RTL text, names at cell start, zebra rows intact in print
- [ ] Headers/footers: no URL/date junk added by the print engine
- [ ] Multi-page sheet: frame + header row repeat sanely, no cut rows

### Update flow (design only — not wired)

Banner UI exists in the placeholder (`#update-banner`, «فيه تحديث جديد» +
«تحديث الآن»/«لاحقًا») and main→renderer plumbing exists
(`housing:update-available` via preload `onUpdateAvailable`); demo it with
`HOUSING_DEMO_UPDATE=1 npm start`. No network check is implemented.

Decision needed with Ahmed before wiring the real thing:

- **Manual (safer default)**: app checks a small version file, banner
  appears, Ahmed downloads the new installer and runs it (SmartScreen
  click-through each version). No secrets inside the app.
- **electron-updater + GitHub Releases**: silent auto-update, but a
  *private* repo requires embedding a GitHub token in the shipped app —
  anyone extracting it could read the repo. Only acceptable with a
  public releases repo or a narrowly-scoped token, and only with
  Ahmed's informed OK.

Data safety either way: updates replace program files only; the local
encrypted store and Drive vault are untouched, and
`deleteAppDataOnUninstall: false` protects data on uninstall/reinstall.

### Security defaults (already in main.js)

`contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`,
navigation locked to the local `file://` shell, external `https://`
links (WhatsApp `wa.me`) opened in the system browser, single-instance
lock, DevTools menu only in dev builds. The renderer bridge is three
narrow functions — extend it deliberately, never expose `ipcRenderer`
or filesystem access wholesale.
