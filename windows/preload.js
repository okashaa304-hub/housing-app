'use strict';
/**
 * Minimal preload bridge. The renderer (shared UI) gets exactly three
 * capabilities and nothing else — no Node, no filesystem, no ipcRenderer.
 * Add new entries here deliberately, one narrow function at a time.
 */
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('housingApp', {
  platform: process.platform, // 'win32' on Ahmed's PC
  isElectron: true,
  appVersion: () => ipcRenderer.invoke('housing:app-version'),
  // Opens the native print dialog (with preview). The UI's print CSS owns
  // A4 portrait / frame / selection rules, same as the frozen app.
  print: () => ipcRenderer.invoke('housing:print'),
  // Drive desktop OAuth (main process): sign-in opens the system browser;
  // only a short-lived access token crosses this bridge. Refresh token /
  // client secret stay encrypted in the main process (safeStorage).
  driveSignIn: () => ipcRenderer.invoke('housing:drive-sign-in'),
  driveAccessToken: (force, silent) => ipcRenderer.invoke(
    'housing:drive-access-token', { force: !!force, silent: !!silent }),
  driveStatus: () => ipcRenderer.invoke('housing:drive-status'),
  driveSignOut: () => ipcRenderer.invoke('housing:drive-sign-out'),
  // Update banner («فيه تحديث جديد»): main sends this only when a newer
  // version is known. Stub for now — see checkForUpdatesStub in main.js.
  onUpdateAvailable: (callback) => {
    if (typeof callback !== 'function') return;
    ipcRenderer.on('housing:update-available', (_event, info) => callback(info));
  },
});
