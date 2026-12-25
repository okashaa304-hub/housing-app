// Real Google Drive adapter — scope drive.file ONLY.
// Drive stores ciphertext only (vault.enc + dated backups) inside the
// app-created folder «المهندس لخدمات الإسكان». With drive.file the app
// can only see files it created; same account + same OAuth project on
// both devices ⇒ both see the same vault.
//
// getAccessToken(forceRefresh?) is injected by the platform wrapper
// (see oauth.mjs TokenManager). This module never sees a password or
// a client secret. Network failures → DriveOfflineError (engine queues
// instead of erroring); 401 → one forced-refresh retry.

import {
  DRIVE_FOLDER_NAME,
  DRIVE_SCOPE,
  DriveApiError,
  DriveOfflineError,
  RevisionConflictError,
} from './adapter.mjs';
import { GOOGLE_OAUTH } from './config.mjs';

const API = 'https://www.googleapis.com/drive/v3';
const UPLOAD_API = 'https://www.googleapis.com/upload/drive/v3';
const FOLDER_MIME = 'application/vnd.google-apps.folder';
const FILE_FIELDS = 'id,name,version,headRevisionId,modifiedTime,size';

const revisionOf = (f) => f.headRevisionId || String(f.version ?? '');

export class GoogleDriveAdapter {
  #folderId = null;

  constructor({ clientId = GOOGLE_OAUTH.desktopClientId, getAccessToken, fetchImpl, timeoutMs = 15000 } = {}) {
    this.timeoutMs = timeoutMs;
    if (typeof getAccessToken !== 'function') {
      throw new TypeError('GoogleDriveAdapter needs getAccessToken from the platform wrapper');
    }
    this.clientId = clientId;
    this.getAccessToken = getAccessToken;
    // Never store native fetch unbound: this.fetchImpl(...) would call
    // it with this=adapter → TypeError «Illegal invocation» in
    // Chrome/Edge, which looked exactly like being offline
    // (live bug 2026-12-22). Arrow wrapper keeps the right receiver.
    this.fetchImpl = fetchImpl || ((...args) => fetch(...args));
    this.scope = DRIVE_SCOPE;
  }

  async #request(url, options = {}, retry = true) {
    let res;
    // Token errors are auth errors, not offline — keep them out of
    // the fetch try/catch so only a real network failure maps to
    // DriveOfflineError.
    const token = await this.getAccessToken(false);
    // Hard 15s timeout per Drive request (Ahmed 2026-12-23: phone sync
    // stuck «جارٍ المزامنة…» with no resolution). A stalled fetch on
    // weak LTE must surface as offline-with-diagnostic, never hang.
    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), this.timeoutMs) : null;
    if (timer && typeof timer.unref === 'function') timer.unref();
    // Timer intentionally not cleared on headers: it also bounds the
    // body read (res.text()/json()) by the caller; aborting a finished
    // request is a no-op.
    try {
      res = await this.fetchImpl(url, {
        ...options,
        ...(ctrl ? { signal: ctrl.signal } : {}),
        headers: { ...(options.headers || {}), Authorization: `Bearer ${token}` },
      });
    } catch (e) {
      if (e && (e.name === 'AbortError' || (ctrl && ctrl.signal.aborted))) {
        throw new DriveOfflineError(undefined,
          `timeout ${Math.round(this.timeoutMs / 1000)}s — الاتصال بـ Drive بطيء أو واقف`);
      }
      if (e instanceof TypeError) {
        throw new DriveOfflineError(undefined,
          `${e.name}: ${String(e.message || e).slice(0, 120)}`);
      }
      throw e;
    }
    if (res.status === 401 && retry) {
      await this.getAccessToken(true);
      return this.#request(url, options, false);
    }
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      let reason = '';
      try {
        const j = JSON.parse(body);
        reason = j?.error?.errors?.[0]?.reason || j?.error?.status
          || j?.error?.message || '';
      } catch { /* non-JSON body: status alone is the diagnostic */ }
      throw new DriveApiError(res.status, String(reason).slice(0, 120));
    }
    return res;
  }

  async #json(url, options) {
    const res = await this.#request(url, options);
    return res.json();
  }

  async ensureFolder() {
    if (this.#folderId) return { id: this.#folderId, name: DRIVE_FOLDER_NAME };
    const q = encodeURIComponent(
      `name='${DRIVE_FOLDER_NAME}' and mimeType='${FOLDER_MIME}' and trashed=false`,
    );
    const found = await this.#json(`${API}/files?q=${q}&fields=files(id,name)`);
    if (found.files?.length) {
      this.#folderId = found.files[0].id;
    } else {
      const created = await this.#json(`${API}/files`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: DRIVE_FOLDER_NAME, mimeType: FOLDER_MIME }),
      });
      this.#folderId = created.id;
    }
    return { id: this.#folderId, name: DRIVE_FOLDER_NAME };
  }

  async #listRaw() {
    const { id } = await this.ensureFolder();
    const q = encodeURIComponent(`'${id}' in parents and trashed=false`);
    const data = await this.#json(
      `${API}/files?q=${q}&fields=files(${FILE_FIELDS})&pageSize=100`,
    );
    return data.files || [];
  }

  async listFiles() {
    return (await this.#listRaw()).map((f) => ({
      id: f.id,
      name: f.name,
      revision: revisionOf(f),
      modifiedAt: f.modifiedTime,
      size: f.size === undefined ? undefined : Number(f.size),
    }));
  }

  async #find(name) {
    return (await this.#listRaw()).find((f) => f.name === name) || null;
  }

  async download(name) {
    const file = await this.#find(name);
    if (!file) return null; // first-run signal, never "empty remote wins"
    const res = await this.#request(`${API}/files/${file.id}?alt=media`);
    return { name: file.name, content: await res.text(), revision: revisionOf(file) };
  }

  async upload(name, content, { expectedRevision } = {}) {
    const existing = await this.#find(name);
    if (expectedRevision === null && existing) throw new RevisionConflictError();
    if (typeof expectedRevision === 'string'
        && (!existing || revisionOf(existing) !== expectedRevision)) {
      throw new RevisionConflictError();
    }
    if (existing) {
      // Drive v3 has no reliable If-Match write; revision was re-read
      // immediately above, and the engine's dated backup + merge-restart
      // covers the remaining race window.
      const updated = await this.#json(
        `${UPLOAD_API}/files/${existing.id}?uploadType=media&fields=${FILE_FIELDS}`,
        { method: 'PATCH', headers: { 'Content-Type': 'text/plain' }, body: content },
      );
      return {
        id: updated.id, name, revision: revisionOf(updated),
        size: updated.size === undefined ? undefined : Number(updated.size),
      };
    }
    const { id: folderId } = await this.ensureFolder();
    const boundary = `housing-${Math.random().toString(36).slice(2)}`;
    const body =
      `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n` +
      `${JSON.stringify({ name, parents: [folderId] })}\r\n` +
      `--${boundary}\r\nContent-Type: text/plain\r\n\r\n${content}\r\n--${boundary}--`;
    const created = await this.#json(
      `${UPLOAD_API}/files?uploadType=multipart&fields=${FILE_FIELDS}`,
      {
        method: 'POST',
        headers: { 'Content-Type': `multipart/related; boundary=${boundary}` },
        body,
      },
    );
    return {
      id: created.id, name, revision: revisionOf(created),
      size: created.size === undefined ? undefined : Number(created.size),
    };
  }

  async deleteFile(name) {
    const file = await this.#find(name);
    if (!file) return false;
    await this.#request(`${API}/files/${file.id}`, { method: 'DELETE' });
    return true;
  }
}
