'use strict';
/**
 * المهندس لخدمات الإسكان — Electron main process (Windows wrapper).
 *
 * Security posture:
 *  - contextIsolation: true, nodeIntegration: false, sandbox: true.
 *  - The renderer only gets the tiny `window.housingApp` bridge from preload.js.
 *  - Navigation away from the local shell is blocked; https links (e.g. wa.me
 *    for WhatsApp sending) open in the system browser instead.
 *  - This wrapper ships CODE ONLY. It must never bundle Ahmed's real encrypted
 *    payload or any client data; data arrives later via the app's own
 *    decrypt/backup-import path and lives in the local encrypted store.
 *
 * UI SWAP POINT:
 *  The real shared UI is being extracted in parallel into ../src/ .
 *  - Dev (`npm start`): if ../src/index.html exists it is loaded, otherwise
 *    the bundled dummy placeholder in ./www/index.html is loaded.
 *  - Packaged build: scripts/copy-shell.mjs copies ../src/ into ./www/
 *    before electron-builder runs (see "dist" script), so the installer
 *    always contains www/. If ../src/index.html does not exist yet, the
 *    placeholder stays and the build still succeeds.
 */
const { app, BrowserWindow, Menu, dialog, ipcMain, safeStorage, shell } = require('electron');
const fs = require('node:fs');
const path = require('node:path');
const { DesktopDriveAuth, createCredentialStore } = require('./oauth-desktop');

const APP_TITLE = 'المهندس لخدمات الإسكان';
const isDev = !app.isPackaged;

function resolveShellPath() {
  if (isDev) {
    const extracted = path.join(__dirname, '..', 'src', 'index.html');
    if (fs.existsSync(extracted)) return extracted;
  }
  return path.join(__dirname, 'www', 'index.html');
}

let mainWindow = null;

// Single instance: a second launch focuses the existing window instead of
// opening a second copy over the same local data.
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });
  app.whenReady().then(createWindow);
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 800,
    minWidth: 1024,
    minHeight: 640,
    title: APP_TITLE,
    icon: path.join(__dirname, 'assets', 'icon.png'),
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
    },
  });

  mainWindow.once('ready-to-show', () => mainWindow.show());
  mainWindow.on('closed', () => { mainWindow = null; });

  // Keep the app on its local shell; send external https links (WhatsApp
  // wa.me etc.) to the system browser. Everything else is denied.
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith('https://')) shell.openExternal(url);
    return { action: 'deny' };
  });
  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (!url.startsWith('file://')) {
      event.preventDefault();
      if (url.startsWith('https://')) shell.openExternal(url);
    }
  });

  buildMenu();
  mainWindow.loadFile(resolveShellPath());
  checkForUpdatesStub();
}

function buildMenu() {
  const template = [
    {
      label: 'ملف',
      submenu: [
        {
          label: 'طباعة…',
          accelerator: 'CmdOrCtrl+P',
          click: () => printWithPreview(),
        },
        { type: 'separator' },
        { label: 'خروج', accelerator: 'Alt+F4', role: 'quit' },
      ],
    },
    {
      label: 'عرض',
      submenu: [
        { label: 'إعادة تحميل', accelerator: 'CmdOrCtrl+R', role: 'reload' },
        { label: 'تكبير', accelerator: 'CmdOrCtrl+=', role: 'zoomIn' },
        { label: 'تصغير', accelerator: 'CmdOrCtrl+-', role: 'zoomOut' },
        { label: 'الحجم الطبيعي', accelerator: 'CmdOrCtrl+0', role: 'resetZoom' },
        ...(isDev
          ? [{ type: 'separator' }, { label: 'أدوات المطور', role: 'toggleDevTools' }]
          : []),
      ],
    },
    {
      label: 'مساعدة',
      submenu: [
        {
          label: 'عن البرنامج',
          click: () =>
            dialog.showMessageBox(mainWindow, {
              type: 'info',
              title: APP_TITLE,
              message: APP_TITLE,
              detail: `الإصدار ${app.getVersion()}`,
            }),
        },
      ],
    },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

/**
 * Print parity with the frozen app is owned by the shared UI's print CSS
 * (A4 portrait, preview first, mouse drag-select with default none, single
 * 2px page frame, uniform table borders). Electron's native print dialog
 * provides the preview; `silent: false` is essential so Ahmed always sees
 * the preview before anything reaches paper. Page size/orientation come
 * from the CSS `@page` rules — do not force landscape or margins here.
 */
function printWithPreview() {
  if (!mainWindow) return;
  mainWindow.webContents.print(
    { silent: false, printBackground: true },
    (success, failureReason) => {
      if (!success && failureReason && failureReason !== 'cancelled') {
        dialog.showErrorBox('الطباعة', `تعذّرت الطباعة: ${failureReason}`);
      }
    },
  );
}

ipcMain.handle('housing:print', () => {
  printWithPreview();
  return true;
});
ipcMain.handle('housing:app-version', () => app.getVersion());

/**
 * Drive sign-in (desktop installed-app OAuth — see oauth-desktop.js).
 * The refresh token (and the client secret, ONLY if Google demands it
 * and Ahmed picks his downloaded JSON himself) live encrypted with
 * safeStorage in userData. The renderer only ever receives a short-lived
 * access token over IPC; secrets never reach it or the repo.
 */
let driveAuth = null;
function getDriveAuth() {
  if (driveAuth) return driveAuth;
  const credFile = path.join(app.getPath('userData'), 'drive-auth.bin');
  const store = createCredentialStore({
    readBlob: () => (fs.existsSync(credFile) ? fs.readFileSync(credFile) : null),
    writeBlob: (blob) => {
      if (!blob) { fs.rmSync(credFile, { force: true }); return; }
      fs.writeFileSync(credFile, blob, { mode: 0o600 });
    },
    encrypt: (text) => {
      if (!safeStorage.isEncryptionAvailable()) {
        throw new Error('تشفير ويندوز مش متاح على الجهاز ده — ما قدرناش نحفظ تسجيل دخول Drive بأمان');
      }
      return safeStorage.encryptString(text);
    },
    decrypt: (blob) => safeStorage.decryptString(blob),
  });
  driveAuth = new DesktopDriveAuth({
    store,
    openExternal: (url) => shell.openExternal(url),
    pickClientSecret: async () => {
      const { canceled, filePaths } = await dialog.showOpenDialog(mainWindow, {
        title: 'اختار ملف client_secret اللي نزّلته من Google Cloud',
        properties: ['openFile'],
        filters: [{ name: 'JSON', extensions: ['json'] }],
      });
      if (canceled || !filePaths.length) return null;
      return fs.readFileSync(filePaths[0], 'utf8');
    },
  });
  return driveAuth;
}

// IPC results are {ok, ...} so Arabic diagnostics survive to the UI
// (thrown IPC errors lose their message shape).
const driveCall = (fn) => async (_event, arg) => {
  try {
    return { ok: true, ...(await fn(getDriveAuth(), arg)) };
  } catch (e) {
    return { ok: false, code: e.code || 'error', message: e.message || String(e) };
  }
};
ipcMain.handle('housing:drive-sign-in', driveCall((auth) => auth.signIn()));
ipcMain.handle('housing:drive-access-token', driveCall((auth, arg) => {
  const a = (arg && typeof arg === 'object') ? arg : { force: !!arg };
  return auth.getAccessToken(!!a.force, { silent: !!a.silent });
}));
ipcMain.handle('housing:drive-status', driveCall(async (auth) => auth.status()));
ipcMain.handle('housing:drive-sign-out', driveCall(async (auth) => auth.signOut()));

/**
 * Auto-update — DESIGN STUB ONLY, no network calls.
 *
 * Planned flow (see README.md "Update flow"): electron-updater against
 * GitHub Releases of Ahmed's private repo. Private-repo updates need a
 * token embedded in the app, which is a real security trade-off to decide
 * with Ahmed first; the safer default may be: check a version file, show
 * the «فيه تحديث جديد» banner, and let Ahmed download/run the new
 * installer manually. Until that decision, this only demonstrates the
 * banner plumbing when HOUSING_DEMO_UPDATE=1 (dev UI test, dummy data).
 */
function checkForUpdatesStub() {
  if (process.env.HOUSING_DEMO_UPDATE === '1' && mainWindow) {
    mainWindow.webContents.once('did-finish-load', () => {
      mainWindow.webContents.send('housing:update-available', {
        version: '0.0.0-demo',
        message: 'فيه تحديث جديد',
      });
    });
  }
  // TODO(after Ahmed approves repo + update channel): real version check.
}

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
app.on('activate', () => {
  if (BrowserWindow.getAllWindows().length === 0) createWindow();
});
