// Vault encryption — AES-GCM with a random master key wrapped by a
// password-derived key (KEK). Browser + Node compatible (WebCrypto only).
//
// Parameters match the frozen single-file app
// (frozen-final-2026-12-22.html, read from its code, payload untouched):
//   PBKDF2-HMAC-SHA-256, 210000 iterations, 16-byte random salt,
//   AES-GCM-256, 12-byte random IV per encryption,
//   envelope { v:2, enc:1, kdf:{salt,iter}, wrapIv, wrapped, iv, data }.
// The master key itself is random bytes, so changing the password only
// re-wraps it, and the secret-phrase recovery wrap (envelope field `rec`,
// opaque here) can keep wrapping the same master key.
//
// Drive only ever stores this envelope as ciphertext (vault.enc /
// backup-*.enc). Plaintext exists in memory only, after unlock.

export const CRYPTO_PARAMS = Object.freeze({
  kdf: 'PBKDF2',
  hash: 'SHA-256',
  iterations: 210000,
  saltBytes: 16,
  ivBytes: 12,
  keyBits: 256,
  cipher: 'AES-GCM',
  envelopeVersion: 2,
});

export class WrongPasswordError extends Error {
  constructor(message = 'كلمة السر غير صحيحة') {
    super(message);
    this.name = 'WrongPasswordError';
    this.code = 'WRONG_PASSWORD';
  }
}

export class VaultFormatError extends Error {
  constructor(message = 'ملف الخزنة غير صالح') {
    super(message);
    this.name = 'VaultFormatError';
    this.code = 'VAULT_FORMAT';
  }
}

const te = new TextEncoder();
const td = new TextDecoder();

function subtle() {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new VaultFormatError('WebCrypto غير متاح في هذه البيئة');
  }
  return c;
}

// Chunked base64 (same approach as the frozen app) — works in browsers
// and Node 24 (global btoa/atob), no Buffer dependency.
export function b64Encode(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i += 32768) {
    s += String.fromCharCode.apply(null, u8.subarray(i, i + 32768));
  }
  return btoa(s);
}

export function b64Decode(str) {
  const b = atob(str);
  const u = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i);
  return u;
}

export function generateMasterKeyRaw() {
  return subtle().getRandomValues(new Uint8Array(CRYPTO_PARAMS.keyBits / 8));
}

async function deriveKek(password, salt, iterations) {
  const base = await subtle().subtle.importKey(
    'raw', te.encode(password), 'PBKDF2', false, ['deriveKey'],
  );
  return subtle().subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: CRYPTO_PARAMS.hash },
    base,
    { name: 'AES-GCM', length: CRYPTO_PARAMS.keyBits },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function aesEncrypt(key, plainU8) {
  const iv = subtle().getRandomValues(new Uint8Array(CRYPTO_PARAMS.ivBytes));
  const ct = new Uint8Array(
    await subtle().subtle.encrypt({ name: 'AES-GCM', iv }, key, plainU8),
  );
  return { iv: b64Encode(iv), data: b64Encode(ct) };
}

async function aesDecrypt(key, ivB64, dataB64) {
  const pt = await subtle().subtle.decrypt(
    { name: 'AES-GCM', iv: b64Decode(ivB64) }, key, b64Decode(dataB64),
  );
  return new Uint8Array(pt);
}

async function importMasterKey(masterKeyRaw) {
  return subtle().subtle.importKey(
    'raw', masterKeyRaw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt'],
  );
}

/**
 * Encrypt a vault object into a JSON-serializable envelope.
 * @param {object} vault  { schemaVersion, records, prefs, ... }
 * @param {string} password  Ahmed's app password (never stored/logged).
 * @param {object} [opts]
 * @param {Uint8Array} [opts.masterKeyRaw]  Reuse the existing master key
 *   (normal sync path, so secret-phrase recovery keeps working).
 *   Omit only when creating a brand-new vault.
 * @param {object} [opts.extra]  Opaque envelope fields to carry over,
 *   e.g. { rec: <secret-phrase wrap> } from the previous envelope.
 * @param {number} [opts.iterations]  PBKDF2 iterations. Defaults to the
 *   frozen app's 210000; overridable for tests / future param bumps.
 *   The value used is stored in the envelope and honoured on decrypt.
 */
export async function encryptVault(vault, password, opts = {}) {
  if (!password) throw new VaultFormatError('كلمة السر مطلوبة للتشفير');
  const masterKeyRaw = opts.masterKeyRaw || generateMasterKeyRaw();
  const iterations = opts.iterations || CRYPTO_PARAMS.iterations;
  const salt = subtle().getRandomValues(new Uint8Array(CRYPTO_PARAMS.saltBytes));
  const kek = await deriveKek(password, salt, iterations);
  const wrapped = await aesEncrypt(kek, masterKeyRaw);
  const body = await aesEncrypt(
    await importMasterKey(masterKeyRaw),
    te.encode(JSON.stringify(vault)),
  );
  return Object.assign({}, opts.extra || {}, {
    v: CRYPTO_PARAMS.envelopeVersion,
    enc: 1,
    kdf: { salt: b64Encode(salt), iter: iterations },
    wrapIv: wrapped.iv,
    wrapped: wrapped.data,
    iv: body.iv,
    data: body.data,
  });
}

function assertEnvelopeShape(env) {
  if (!env || typeof env !== 'object' || env.enc !== 1
      || !env.kdf || typeof env.kdf.salt !== 'string'
      || !Number.isInteger(env.kdf.iter) || env.kdf.iter <= 0
      || typeof env.wrapIv !== 'string' || typeof env.wrapped !== 'string'
      || typeof env.iv !== 'string' || typeof env.data !== 'string') {
    throw new VaultFormatError();
  }
}

/**
 * Decrypt an envelope. Wrong password (or tampered ciphertext) fails
 * cleanly with WrongPasswordError — AES-GCM authentication, no partial
 * plaintext, nothing written anywhere.
 * @returns {Promise<{vault: object, masterKeyRaw: Uint8Array}>}
 */
export async function decryptVault(envelope, password) {
  assertEnvelopeShape(envelope);
  if (!password) throw new WrongPasswordError();
  let masterKeyRaw;
  try {
    const kek = await deriveKek(
      password, b64Decode(envelope.kdf.salt), envelope.kdf.iter,
    );
    masterKeyRaw = await aesDecrypt(kek, envelope.wrapIv, envelope.wrapped);
  } catch (e) {
    if (e instanceof VaultFormatError) throw e;
    throw new WrongPasswordError();
  }
  let plainText;
  try {
    const pt = await aesDecrypt(
      await importMasterKey(masterKeyRaw), envelope.iv, envelope.data,
    );
    plainText = td.decode(pt);
  } catch {
    // Master key unwrapped but body failed authentication: corrupted file.
    throw new VaultFormatError('ملف الخزنة تالف');
  }
  let vault;
  try {
    vault = JSON.parse(plainText);
  } catch {
    throw new VaultFormatError('ملف الخزنة تالف');
  }
  return { vault, masterKeyRaw };
}

export function serializeEnvelope(envelope) {
  return JSON.stringify(envelope);
}

export function deserializeEnvelope(text) {
  let env;
  try {
    env = JSON.parse(text);
  } catch {
    throw new VaultFormatError();
  }
  assertEnvelopeShape(env);
  return env;
}
