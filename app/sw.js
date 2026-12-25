/* المهندس لخدمات الإسكان — PWA service worker.
 * Caches ONLY the app shell (code + icons). Client data never touches the
 * network or this cache: it lives encrypted in IndexedDB on the device.
 * Bump CACHE_VERSION on every shell release so devices pick up the update.
 */
'use strict';

var CACHE_VERSION = 'housing-shell-v20';
var SHELL = [
  './',
  './index.html',
  './manifest.webmanifest',
  './ui/styles.css',
  './ui/app.js',
  './ui/sync-ui.js',
  './ui/mobile-login.js',
  './sync/engine.mjs',
  './sync/merge.mjs',
  './sync/records.mjs',
  './sync/crypto.mjs',
  './sync/state.mjs',
  './sync/backup.mjs',
  './sync/migrate.mjs',
  './drive/google.mjs',
  './drive/config.mjs',
  './drive/adapter.mjs',
  './storage/storage.js',
  './storage/importer.js',
  './icons/icon-192.png',
  './icons/icon-512.png',
  './icons/icon-maskable-512.png',
  './icons/apple-touch-icon.png'
];

self.addEventListener('install', function (e) {
  e.waitUntil(
    caches.open(CACHE_VERSION)
      .then(function (c) { return c.addAll(SHELL); })
      .then(function () { return self.skipWaiting(); })
  );
});

self.addEventListener('activate', function (e) {
  e.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.map(function (k) {
        return k === CACHE_VERSION ? null : caches.delete(k);
      }));
    }).then(function () { return self.clients.claim(); })
  );
});

self.addEventListener('fetch', function (e) {
  var req = e.request;
  if (req.method !== 'GET') return;
  var url = new URL(req.url);
  if (url.origin !== self.location.origin) return; /* never intercept APIs/Drive */
  if (/\/(version\.json|downloads\/)/.test(url.pathname)) return; /* update check + APK: network only, never cached */

  /* navigations: shell from cache (offline-first), refresh in background */
  if (req.mode === 'navigate') {
    e.respondWith(
      caches.match('./index.html').then(function (hit) {
        var net = fetch(req).then(function (res) {
          if (res && res.ok) {
            var copy = res.clone();
            caches.open(CACHE_VERSION).then(function (c) { c.put('./index.html', copy); });
          }
          return res;
        }).catch(function () { return hit; });
        return hit || net;
      })
    );
    return;
  }

  /* static shell assets: cache-first, then network + cache fill */
  e.respondWith(
    caches.match(req, { ignoreSearch: true }).then(function (hit) {
      if (hit) return hit;
      return fetch(req).then(function (res) {
        if (res && res.ok) {
          var copy = res.clone();
          caches.open(CACHE_VERSION).then(function (c) { c.put(req, copy); });
        }
        return res;
      });
    })
  );
});
