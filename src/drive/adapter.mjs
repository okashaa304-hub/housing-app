// Google Drive adapter interface (scope: drive.file ONLY).
//
// The app creates its own folder «المهندس لخدمات الإسكان» — required for
// drive.file visibility: with that scope the app can only see files it
// created itself. Same Google account + same OAuth project on both
// devices ⇒ both see the same vault. Drive stores ciphertext only:
//   vault.enc               the single encrypted sync vault (JSON envelope)
//   backup-YYYY-MM-DD-HHmm.enc  dated encrypted backups, keep last ~10
//
// Every implementation (mock now, real Google later) must provide:
//
//   ensureFolder() -> Promise<{id, name}>
//     Find or create the app folder.
//   listFiles() -> Promise<Array<{id, name, revision, modifiedAt}>>
//     Files inside the app folder.
//   download(name) -> Promise<{name, content, revision} | null>
//     null when the file does not exist (first-run signal — never treat
//     a missing vault as "empty remote wins" over local data).
//   upload(name, content, {expectedRevision}) -> Promise<{name, revision}>
//     expectedRevision === undefined: create-or-overwrite unconditionally
//       (backups only).
//     expectedRevision === null: file must not exist yet (first create).
//     expectedRevision === string: file's current revision must equal it,
//       otherwise throw RevisionConflictError so the engine restarts the
//       merge instead of overwriting (SYNC_DESIGN step 5).
//   deleteFile(name) -> Promise<boolean>   (backup rotation)
//
// `content` is the envelope JSON text; `revision` is an opaque etag-like
// string that changes on every write.

export const DRIVE_FOLDER_NAME = 'المهندس لخدمات الإسكان';
export const VAULT_FILE_NAME = 'vault.enc';
export const DRIVE_SCOPE = 'https://www.googleapis.com/auth/drive.file';

export class RevisionConflictError extends Error {
  constructor(message = 'الملف اتغيّر على Drive أثناء المزامنة') {
    super(message);
    this.name = 'RevisionConflictError';
    this.code = 'REVISION_CONFLICT';
  }
}

export class DriveOfflineError extends Error {
  // diag: short technical cause (e.g. fetch TypeError message) shown in
  // the UI so a screenshot identifies the failure. Never contains a
  // token or secret — only the error name/message from fetch itself.
  constructor(message = 'الاتصال بـ Drive فشل', diag = '') {
    super(message);
    this.name = 'DriveOfflineError';
    this.code = 'DRIVE_OFFLINE';
    this.diag = diag;
  }
}

export class DriveApiError extends Error {
  // Drive answered with an HTTP error — NOT offline. Carries the status
  // (401/403/404/…) plus Google's error reason when present, so the UI
  // can show e.g. «Drive رد بخطأ 403» instead of a generic failure.
  constructor(status, reason = '') {
    super(`Drive API ${status}${reason ? ': ' + reason : ''}`);
    this.name = 'DriveApiError';
    this.code = 'DRIVE_API';
    this.status = status;
    this.reason = reason;
    this.diag = `HTTP ${status}${reason ? ' ' + reason : ''}`;
  }
}

const REQUIRED_METHODS = ['ensureFolder', 'listFiles', 'download', 'upload', 'deleteFile'];

export function assertDriveAdapter(adapter) {
  for (const m of REQUIRED_METHODS) {
    if (!adapter || typeof adapter[m] !== 'function') {
      throw new TypeError(`Drive adapter ناقصه دالة: ${m}`);
    }
  }
  return adapter;
}
