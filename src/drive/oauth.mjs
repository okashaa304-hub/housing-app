// OAuth 2.0 helpers — installed-app flow with PKCE, scope drive.file ONLY.
//
// Desktop (Electron): loopback redirect http://127.0.0.1:<port>/oauth2callback
//   opened in the system browser; Ahmed signs in himself. The wrapper
//   captures the code, then exchangeCode() swaps it for tokens.
// Android (Capacitor): native Google Sign-In / Credential Manager using
//   the Android client (package com.ahmed.housing); buildAndroidAuthUrl
//   is the fallback custom-scheme flow.
// PWA: needs a separate Web client (see config.mjs / NEXT_STEPS_AR.md).
//
// No password ever touches this code. No client secret is stored in the
// codebase; if Google's token endpoint ever demands one for the desktop
// client, the wrapper must read it at runtime from Ahmed's own PC only
// (never chat, never repo) and pass it transiently via `clientSecret`.

import { DRIVE_SCOPE } from './adapter.mjs';
import { GOOGLE_OAUTH } from './config.mjs';

export const AUTH_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth';
export const TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token';

const b64url = (bytes) =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export function generateCodeVerifier(randomBytes) {
  const bytes = randomBytes
    ? randomBytes(64)
    : crypto.getRandomValues(new Uint8Array(64));
  return b64url(bytes);
}

export async function codeChallengeS256(verifier) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return b64url(new Uint8Array(digest));
}

export function generateState(randomBytes) {
  const bytes = randomBytes
    ? randomBytes(16)
    : crypto.getRandomValues(new Uint8Array(16));
  return b64url(bytes);
}

function buildAuthUrl({ clientId, redirectUri, state, codeChallenge }) {
  const u = new URL(AUTH_ENDPOINT);
  u.searchParams.set('client_id', clientId);
  u.searchParams.set('redirect_uri', redirectUri);
  u.searchParams.set('response_type', 'code');
  u.searchParams.set('scope', DRIVE_SCOPE);
  u.searchParams.set('access_type', 'offline');
  u.searchParams.set('prompt', 'consent');
  u.searchParams.set('include_granted_scopes', 'true');
  u.searchParams.set('code_challenge', codeChallenge);
  u.searchParams.set('code_challenge_method', 'S256');
  if (state) u.searchParams.set('state', state);
  return u.toString();
}

export function buildDesktopAuthUrl({ port, state, codeChallenge, clientId = GOOGLE_OAUTH.desktopClientId }) {
  if (!port) throw new TypeError('loopback port required');
  return buildAuthUrl({
    clientId,
    redirectUri: `http://127.0.0.1:${port}/oauth2callback`,
    state,
    codeChallenge,
  });
}

// Google requires the reverse-client-ID scheme for Android browser OAuth;
// a package-name scheme is rejected with 400 invalid_request.
export const ANDROID_REDIRECT_URI =
  'com.googleusercontent.apps.1062990595339-t6psoi59b5meavlr99kcujkjfouef39q:/oauth2redirect';

export function buildAndroidAuthUrl({ state, codeChallenge, clientId = GOOGLE_OAUTH.androidClientId }) {
  return buildAuthUrl({ clientId, redirectUri: ANDROID_REDIRECT_URI, state, codeChallenge });
}

/** Parse the loopback/custom-scheme redirect; verifies state. */
export function parseAuthRedirect(url, expectedState) {
  const u = new URL(url);
  const error = u.searchParams.get('error');
  if (error) throw new Error(`Google sign-in error: ${error}`);
  const state = u.searchParams.get('state');
  if (expectedState && state !== expectedState) throw new Error('OAuth state mismatch');
  const code = u.searchParams.get('code');
  if (!code) throw new Error('OAuth redirect missing code');
  return { code, state };
}

async function tokenRequest(params, fetchImpl) {
  const doFetch = fetchImpl || ((...args) => fetch(...args));
  const res = await doFetch(TOKEN_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(params).toString(),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.access_token) {
    throw new Error(`Token request failed (${res.status}): ${data.error || 'unknown'}`);
  }
  return {
    accessToken: data.access_token,
    refreshToken: data.refresh_token || null,
    expiresAt: Date.now() + (Number(data.expires_in) || 3600) * 1000,
    scope: data.scope || DRIVE_SCOPE,
  };
}

export function exchangeCode({ code, redirectUri, codeVerifier, clientId, clientSecret, fetchImpl }) {
  const params = {
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri,
    client_id: clientId,
    code_verifier: codeVerifier,
  };
  if (clientSecret) params.client_secret = clientSecret; // runtime-only, never stored
  return tokenRequest(params, fetchImpl);
}

export function refreshAccessToken({ refreshToken, clientId, clientSecret, fetchImpl }) {
  const params = { grant_type: 'refresh_token', refresh_token: refreshToken, client_id: clientId };
  if (clientSecret) params.client_secret = clientSecret;
  return tokenRequest(params, fetchImpl);
}

/** In-memory token holder; persistence (encrypted, on-device) is the wrapper's job. */
export class TokenManager {
  #tokens = null;
  constructor({ clientId, clientSecret, fetchImpl, now = () => Date.now() }) {
    this.clientId = clientId;
    this.clientSecret = clientSecret || null;
    this.fetchImpl = fetchImpl;
    this.now = now;
  }
  setTokens(tokens) { this.#tokens = tokens; }
  get refreshToken() { return this.#tokens?.refreshToken || null; }
  async getAccessToken(forceRefresh = false) {
    if (!this.#tokens) throw new Error('Not signed in to Google');
    const fresh = this.#tokens.expiresAt - this.now() > 60_000;
    if (!forceRefresh && fresh) return this.#tokens.accessToken;
    if (!this.#tokens.refreshToken) throw new Error('Google session expired — sign in again');
    const next = await refreshAccessToken({
      refreshToken: this.#tokens.refreshToken,
      clientId: this.clientId,
      clientSecret: this.clientSecret,
      fetchImpl: this.fetchImpl,
    });
    this.#tokens = { ...next, refreshToken: next.refreshToken || this.#tokens.refreshToken };
    return this.#tokens.accessToken;
  }
}
