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
  // Update banner («فيه تحديث جديد»): main sends this only when a newer
  // version is known. Stub for now — see checkForUpdatesStub in main.js.
  onUpdateAvailable: (callback) => {
    if (typeof callback !== 'function') return;
    ipcRenderer.on('housing:update-available', (_event, info) => callback(info));
  },
});
