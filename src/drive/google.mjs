// Real Google Drive adapter — STUB ONLY, not yet implemented.
//
// TODO(integration): waiting on Ahmed's Google Cloud project
// (GOOGLE_SETUP_AR.md). He signs in himself and sends back only the
// Desktop Client ID (not secret); the client secret / JSON is never
// sent in chat and no credential of any kind lives in this codebase.
//
// Planned implementation, scope drive.file ONLY
// (https://www.googleapis.com/auth/drive.file):
//   - OAuth per platform, same project: Android client (package
//     com.ahmed.housing + release SHA-1) via Credential Manager /
//     Google Sign-In; Desktop installed-app client via loopback
//     redirect + PKCE. Consent screen published "In production"
//     (drive.file is non-sensitive; Testing mode would expire refresh
//     tokens every 7 days). getAccessToken() is injected by the
//     platform wrapper — this module never sees a password.
//   - ensureFolder: GET drive/v3/files?q=name='المهندس لخدمات الإسكان'
//     and mimeType='application/vnd.google-apps.folder' and trashed=false
//     (drive.file only returns app-created files); POST create if absent.
//   - listFiles: GET drive/v3/files?q='<folderId>' in parents
//     &fields=files(id,name,version,headRevisionId,modifiedTime).
//   - download: GET drive/v3/files/{id}?alt=media; revision =
//     headRevisionId (fallback: version).
//   - upload: multipart POST (create) / PATCH uploadType=media (update)
//     to upload/drive/v3/files[/{id}].
//     TODO(integration): verify revision-check strategy against the live
//     API — Drive v3 does not offer a reliable If-Match conditional
//     write, so expectedRevision is enforced by re-reading metadata
//     (headRevisionId) immediately before the PATCH and throwing
//     RevisionConflictError on mismatch; the remaining race window is
//     covered by the dated backup + merge-restart in the engine.
//   - deleteFile: DELETE drive/v3/files/{id} (backup rotation).
//   - Network failures → DriveOfflineError so the engine queues instead
//     of erroring; 401 → one token refresh retry, then surface sign-in.

import { DRIVE_SCOPE } from './adapter.mjs';

export class NotImplementedError extends Error {
  constructor(method) {
    super(`GoogleDriveAdapter.${method} لسه مش متنفذة — مستنية Client ID من أحمد`);
    this.name = 'NotImplementedError';
    this.code = 'NOT_IMPLEMENTED';
  }
}

export class GoogleDriveAdapter {
  /**
   * @param {object} opts
   * @param {string} [opts.clientId]  OAuth client ID (not secret),
   *   supplied at runtime once Ahmed sends it. Never hard-code here.
   * @param {() => Promise<string>} [opts.getAccessToken]  Platform
   *   wrapper supplies a drive.file access token.
   */
  constructor({ clientId, getAccessToken } = {}) {
    this.clientId = clientId || null;
    this.getAccessToken = getAccessToken || null;
    this.scope = DRIVE_SCOPE;
  }

  async ensureFolder() { throw new NotImplementedError('ensureFolder'); }
  async listFiles() { throw new NotImplementedError('listFiles'); }
  async download() { throw new NotImplementedError('download'); }
  async upload() { throw new NotImplementedError('upload'); }
  async deleteFile() { throw new NotImplementedError('deleteFile'); }
}
