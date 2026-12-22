// Public OAuth configuration. Client IDs are NOT secrets — they identify
// the app to Google and are safe to ship in code. No client secret is
// stored anywhere in this codebase; Ahmed never sends one in chat.
// Project: housing-sync, consent screen published "In production"
// (confirmed 2026-12-22), scope drive.file ONLY.

import { DRIVE_SCOPE } from './adapter.mjs';

export const GOOGLE_OAUTH = Object.freeze({
  projectId: 'housing-sync-518509',
  scope: DRIVE_SCOPE,
  desktopClientId:
    '1062990595339-mjpqlbqttru5spumbjffcg500ocmtcpc.apps.googleusercontent.com',
  androidClientId:
    '1062990595339-t6psoi59b5meavlr99kcujkjfouef39q.apps.googleusercontent.com',
  androidPackage: 'com.ahmed.housing',
  // Web OAuth client (housing-web) for the PWA on GitHub Pages,
  // authorized JavaScript origin https://okashaa304-hub.github.io.
  // Created by Ahmed 2026-12-22; Client ID is not a secret.
  webClientId:
    '1062990595339-qrhpav6s2qeto2fr4b4i7u69ncaocosb.apps.googleusercontent.com',
  webOrigin: 'https://okashaa304-hub.github.io',
  siteUrl: 'https://okashaa304-hub.github.io/housing-app/',
});
