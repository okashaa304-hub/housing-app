// Sync engine: orchestrates download → decrypt → merge → backup →
// encrypt → upload against a Drive adapter (mock today, Google later).
// Implements docs/SYNC_DESIGN.md end to end:
//   - first-run: no vault.enc ⇒ create it from local data; an existing
//     vault is downloaded/merged, never replaced by an empty local one
//   - schemaVersion newer on Drive ⇒ pause («حدّث التطبيق الأول»),
//     local data untouched and fully usable offline
//   - both-changed records ⇒ conflict queue, other records still sync
//   - dated encrypted backup of the previous remote before any upload
//     that changes the vault, rotated to the last ~10
//   - revision/etag changed between download and upload ⇒ restart merge
//   - offline edits queue in the dirty queue; state machine drives the
//     UI label متزامن / جارٍ المزامنة / في انتظار المزامنة / تعارض
//
// The password is held in memory only (already entered for local
// unlock); the master key recovered from the remote envelope is reused
// for re-encryption so secret-phrase recovery (`rec` wrap) keeps
// working. Nothing here logs or persists either.

import {
  decryptVault,
  deserializeEnvelope,
  encryptVault,
  serializeEnvelope,
} from './crypto.mjs';
import { mergeVaults } from './merge.mjs';
import {
  backupNameFor, planBackupRotation, preReplaceBackupNameFor, BACKUP_KEEP,
} from './backup.mjs';
import { DirtyQueue, SyncStateMachine, SYNC_STATES } from './state.mjs';
import {
  createRecord,
  createVault,
  deleteRecord,
  editRecord,
  validateVault,
  vaultsEqual,
  SUPPORTED_SCHEMA_VERSION,
} from './records.mjs';
import {
  assertDriveAdapter,
  RevisionConflictError,
  VAULT_FILE_NAME,
} from '../drive/adapter.mjs';

/* app19: replacing an unopenable Drive vault failed at a named stage.
 * `stage` is 'openable' (refused: the vault DOES open — sync normally
 * instead), 'backup' (nothing on Drive was touched), 'upload' or
 * 'verify' (the pre-replace backup exists under `backupName`).
 * Local data is untouched in every case. */
export class DriveReplaceError extends Error {
  constructor(message, { stage, backupName = null, cause } = {}) {
    super(message);
    this.name = 'DriveReplaceError';
    this.code = 'DRIVE_REPLACE_FAILED';
    this.stage = stage;
    this.backupName = backupName;
    if (cause) this.cause = cause;
  }
}

export class SyncEngine {
  #drive;
  #password;
  #previousPassword = null;
  #masterKeyRaw = null;
  #envelopeExtra = undefined;
  #now;
  #cryptoIterations;
  #supportedSchemaVersion;
  #backupKeep;
  #maxRestarts;

  constructor({
    drive,
    deviceId,
    password,
    previousPassword = null, // app18 rotation: decrypt old, encrypt new
    vault = createVault(),
    baseVersions = {},
    basePrefs = undefined,
    dirty = [],
    online = true,
    now,
    cryptoIterations, // tests only; default = frozen app's 210000
    masterKeyRaw = null,
    envelopeExtra = undefined,
    supportedSchemaVersion = SUPPORTED_SCHEMA_VERSION,
    backupKeep = BACKUP_KEEP,
    maxRestarts = 3,
  } = {}) {
    this.#drive = assertDriveAdapter(drive);
    if (!deviceId) throw new TypeError('deviceId مطلوب');
    if (!password) throw new TypeError('password مطلوبة (في الذاكرة بس)');
    if (!validateVault(vault)) throw new TypeError('vault غير صالحة');
    this.deviceId = deviceId;
    this.#password = password;
    this.#previousPassword = previousPassword || null;
    this.vault = structuredClone(vault);
    this.baseVersions = { ...baseVersions };
    this.basePrefs = basePrefs === undefined ? undefined : structuredClone(basePrefs);
    this.dirty = new DirtyQueue(dirty);
    this.conflicts = [];
    this.prefsConflict = null;
    this.online = online;
    this.lastSyncAt = null;
    this.stateMachine = new SyncStateMachine(
      this.dirty.isEmpty ? SYNC_STATES.SYNCED : SYNC_STATES.WAITING,
    );
    // Reuse the local master key on first create so the secret-phrase
    // recovery wrap (envelopeExtra.rec) keeps wrapping the same key.
    this.#masterKeyRaw = masterKeyRaw || null;
    this.#envelopeExtra = envelopeExtra;
    this.#now = now || (() => new Date());
    this.#cryptoIterations = cryptoIterations;
    this.#supportedSchemaVersion = supportedSchemaVersion;
    this.#backupKeep = backupKeep;
    this.#maxRestarts = maxRestarts;
  }

  get state() { return this.stateMachine.state; }
  get stateLabelAr() { return this.stateMachine.labelAr; }
  get records() { return this.vault.records; }
  visibleRecords(sheet) {
    return this.vault.records.filter(
      (r) => !r.deleted && (sheet === undefined || r.sheet === sheet),
    );
  }

  // ---- local edits (work fully offline; queue for next sync) ----

  #touch(record) {
    const i = this.vault.records.findIndex((r) => r.id === record.id);
    if (i >= 0) this.vault.records[i] = record;
    else this.vault.records.push(record);
    this.dirty.mark(record.id);
    if (this.state !== SYNC_STATES.CONFLICT) {
      this.stateMachine.set(SYNC_STATES.WAITING);
    }
    return record;
  }

  addRecord(sheet, data) {
    return this.#touch(createRecord({
      sheet, data, deviceId: this.deviceId, now: this.#now(),
    }));
  }

  editRecord(id, patch) {
    const current = this.#find(id);
    return this.#touch(editRecord(current, patch, {
      deviceId: this.deviceId, now: this.#now(),
    }));
  }

  deleteRecord(id) {
    const current = this.#find(id);
    return this.#touch(deleteRecord(current, {
      deviceId: this.deviceId, now: this.#now(),
    }));
  }

  #find(id) {
    const r = this.vault.records.find((x) => x.id === id);
    if (!r) throw new TypeError(`سجل غير موجود: ${id}`);
    return r;
  }

  setOnline(online) {
    this.online = online;
    if (!online && !this.dirty.isEmpty && this.state !== SYNC_STATES.CONFLICT) {
      this.stateMachine.set(SYNC_STATES.WAITING);
    }
  }

  // ---- conflict resolution (Ahmed picks; UI shows both versions) ----

  resolveConflict(id, choice) {
    const idx = this.conflicts.findIndex((c) => c.id === id);
    if (idx < 0) throw new TypeError(`مفيش تعارض للسجل: ${id}`);
    if (choice !== 'local' && choice !== 'remote') {
      throw new TypeError("choice لازم تكون 'local' أو 'remote'");
    }
    const conflict = this.conflicts[idx];
    this.conflicts.splice(idx, 1);

    if (choice === 'remote') {
      this.vault.records = this.vault.records.filter((r) => r.id !== id);
      if (conflict.remote) this.vault.records.push(structuredClone(conflict.remote));
      if (conflict.remote) this.baseVersions[id] = conflict.remote.version;
      else delete this.baseVersions[id];
      this.dirty.clear([id]);
    } else {
      // Local wins by becoming a brand-new version on top of the remote
      // one, with base reset to the remote version — next sync sees a
      // clean one-side change, not another conflict.
      const local = conflict.local || this.#find(id);
      const winner = {
        ...structuredClone(local),
        version: Math.max(local.version, conflict.remote?.version || 0) + 1,
        updatedAt: this.#now().toISOString(),
        deviceId: this.deviceId,
      };
      this.vault.records = this.vault.records.filter((r) => r.id !== id);
      this.vault.records.push(winner);
      if (conflict.remote) this.baseVersions[id] = conflict.remote.version;
      else delete this.baseVersions[id];
      this.dirty.mark(id);
    }

    if (this.conflicts.length === 0) {
      this.stateMachine.set(
        this.dirty.isEmpty ? SYNC_STATES.SYNCED : SYNC_STATES.WAITING,
      );
    }
  }

  resolvePrefsConflict(choice) {
    if (!this.prefsConflict) return;
    if (choice === 'remote') {
      this.vault.prefs = structuredClone(this.prefsConflict.remote);
      this.basePrefs = structuredClone(this.prefsConflict.remote);
    } else {
      // Keep local prefs; base becomes remote so next sync uploads them.
      this.basePrefs = structuredClone(this.prefsConflict.remote);
    }
    this.prefsConflict = null;
  }

  // ---- persistence of engine bookkeeping (storage layer) ----

  exportState() {
    return {
      vault: structuredClone(this.vault),
      baseVersions: { ...this.baseVersions },
      basePrefs: this.basePrefs === undefined ? undefined : structuredClone(this.basePrefs),
      dirty: this.dirty.serialize(),
      lastSyncAt: this.lastSyncAt,
    };
  }

  // ---- sync ----

  async #encrypt(vault, extra) {
    const envelope = await encryptVault(vault, this.#password, {
      masterKeyRaw: this.#masterKeyRaw || undefined,
      iterations: this.#cryptoIterations,
      extra,
    });
    return serializeEnvelope(envelope);
  }

  async #writeBackup(previousRemoteContent) {
    const names = (await this.#drive.listFiles()).map((f) => f.name);
    const name = backupNameFor(this.#now(), names);
    await this.#drive.upload(name, previousRemoteContent);
    const plan = planBackupRotation([...names, name], this.#backupKeep);
    for (const stale of plan.delete) await this.#drive.deleteFile(stale);
    return name;
  }

  /**
   * Run one sync. Returns a result object; throws WrongPasswordError if
   * the Drive vault cannot be opened with this password (local data
   * untouched), DriveOfflineError etc. from the adapter.
   * @returns {Promise<{status: string, uploaded: boolean,
   *   backupName: string|null, conflicts: object[], restarts: number,
   *   message?: string}>}
   */
  async sync() {
    // this.online (navigator.onLine) is a hint only and must never
    // block an attempt: it false-negatives on some browsers/networks
    // (Edge, 2026-12-22 — Ahmed connected but told «مفيش نت»). Always
    // try the adapter; only a real network failure (DRIVE_OFFLINE
    // from the adapter's fetch) reports offline, below.

    this.stateMachine.set(SYNC_STATES.SYNCING);
    let restarts = 0;
    try {
      await this.#drive.ensureFolder();
      for (;;) {
        const remoteFile = await this.#drive.download(VAULT_FILE_NAME);

        // First run: no vault on Drive yet → create it from local data
        // (even if local is empty, this establishes the vault; an
        // existing vault is never replaced by an empty local one
        // because that case takes the download/merge path below).
        if (!remoteFile) {
          const content = await this.#encrypt(this.vault, this.#envelopeExtra);
          try {
            await this.#drive.upload(VAULT_FILE_NAME, content, { expectedRevision: null });
          } catch (e) {
            if (e instanceof RevisionConflictError && restarts < this.#maxRestarts) {
              restarts++; // someone created it meanwhile → merge instead
              continue;
            }
            throw e;
          }
          this.#afterSuccessfulSync(this.vault, {
            baseVersions: Object.fromEntries(
              this.vault.records.map((r) => [r.id, r.version]),
            ),
            conflicts: [],
            prefsConflict: null,
          });
          return {
            status: 'created', uploaded: true, backupName: null,
            conflicts: [], restarts, rotated: false,
          };
        }

        const envelope = deserializeEnvelope(remoteFile.content);
        let remoteVault, masterKeyRaw, rotated = false;
        try {
          ({ vault: remoteVault, masterKeyRaw } = await decryptVault(
            envelope, this.#password,
          ));
        } catch (e) {
          /* app18 password rotation: the Drive vault may still be
             encrypted with the previous password (held in memory /
             ciphertext only). Decrypt with it, then re-upload merged
             encrypted with the current password below — even when no
             record changed. Master key + rec wrap carry over. */
          if (!e || e.code !== 'WRONG_PASSWORD' || !this.#previousPassword
              || this.#previousPassword === this.#password) throw e;
          ({ vault: remoteVault, masterKeyRaw } = await decryptVault(
            envelope, this.#previousPassword,
          ));
          rotated = true;
        }
        this.#masterKeyRaw = masterKeyRaw;
        if (!validateVault(remoteVault)) {
          throw new TypeError('خزنة Drive فيها بيانات غير صالحة');
        }

        const result = mergeVaults(this.vault, remoteVault, {
          baseVersions: this.baseVersions,
          basePrefs: this.basePrefs,
          supportedSchemaVersion: this.#supportedSchemaVersion,
        });

        if (result.status === 'schema-pause') {
          this.stateMachine.set(SYNC_STATES.PAUSED);
          return {
            status: 'schema-pause', uploaded: false, backupName: null,
            conflicts: [], restarts, message: result.message,
            rotated: false,
          };
        }

        let backupName = null;
        let uploaded = false;
        if (rotated || !vaultsEqual(result.merged, remoteVault)) {
          // Backup the previous remote ciphertext before changing it.
          backupName = await this.#writeBackup(remoteFile.content);
          // Carry the secret-phrase recovery wrap over untouched.
          const extra = envelope.rec !== undefined ? { rec: envelope.rec } : this.#envelopeExtra;
          const content = await this.#encrypt(result.merged, extra);
          try {
            await this.#drive.upload(VAULT_FILE_NAME, content, {
              expectedRevision: remoteFile.revision,
            });
            uploaded = true;
          } catch (e) {
            if (e instanceof RevisionConflictError && restarts < this.#maxRestarts) {
              restarts++; // remote changed mid-sync → restart the merge
              continue;
            }
            throw e;
          }
        }

        this.#afterSuccessfulSync(result.localAfter, result);
        return {
          status: result.conflicts.length ? 'conflict' : 'synced',
          uploaded,
          backupName,
          conflicts: result.conflicts,
          restarts,
          rotated: rotated && uploaded,
        };
      }
    } catch (e) {
      if (e && e.code === 'DRIVE_OFFLINE') {
        // Real network failure: local vault + dirty queue untouched,
        // edits stay queued safely for the next attempt.
        this.stateMachine.set(
          this.conflicts.length ? SYNC_STATES.CONFLICT : SYNC_STATES.WAITING,
        );
        return {
          status: 'offline', uploaded: false, backupName: null,
          conflicts: this.conflicts, restarts,
          diag: e.diag || e.message || '',
        };
      }
      if (e && e.code === 'REVISION_CONFLICT') {
        this.stateMachine.set(SYNC_STATES.WAITING);
        return {
          status: 'revision-conflict', uploaded: false, backupName: null,
          conflicts: this.conflicts, restarts,
        };
      }
      this.stateMachine.set(SYNC_STATES.ERROR);
      throw e;
    }
  }

  /**
   * app19 (Ahmed approved 2026-12-25: «بيانات الفون كاملة واستبدل خزنة
   * Drive بيها»): the Drive vault is encrypted with a password nobody
   * remembers, so sync can never open it. Replace it with THIS
   * device's vault under the current (unified) password — but only
   * after copying the old ciphertext verbatim to a dated
   * «قبل-الاستبدال» file that backup rotation never deletes, and
   * verify the new vault by re-downloading and decrypting it.
   * Refuses outright if the remote vault opens with the current or
   * the pending-rotation previous password (normal sync/rotation is
   * the right path then). Local data is never modified here.
   * @returns {Promise<{status:'replaced', uploaded:true,
   *   backupName:string|null, recordCount:number, conflicts:[]}>}
   */
  async replaceRemoteVault() {
    this.stateMachine.set(SYNC_STATES.SYNCING);
    let backupName = null;
    try {
      await this.#drive.ensureFolder();
      const remoteFile = await this.#drive.download(VAULT_FILE_NAME);

      if (remoteFile) {
        // Guard: never replace a vault we can actually open.
        let envelope = null;
        try { envelope = deserializeEnvelope(remoteFile.content); } catch (e) { /* unreadable: backup copy below still preserves it */ }
        if (envelope) {
          for (const pass of [this.#password, this.#previousPassword]) {
            if (!pass) continue;
            try {
              await decryptVault(envelope, pass);
              throw new DriveReplaceError(
                'خزنة Drive بتتفتح بكلمة السر الحالية — زامن عادي بدل الاستبدال',
                { stage: 'openable' },
              );
            } catch (e) {
              if (e instanceof DriveReplaceError) throw e;
              if (!e || e.code !== 'WRONG_PASSWORD') throw e;
            }
          }
        }

        // (1)+(2) Copy the old ciphertext verbatim, then prove the
        // copy is really there (id/size + byte-identical re-download)
        // BEFORE the original vault file is touched at all.
        try {
          const names = (await this.#drive.listFiles()).map((f) => f.name);
          backupName = preReplaceBackupNameFor(this.#now(), names);
          const up = await this.#drive.upload(backupName, remoteFile.content, {
            expectedRevision: null,
          });
          if (!up || !up.revision
              || (up.size !== undefined && up.size !== remoteFile.content.length)) {
            throw new Error('رفع النسخة الاحتياطية ما تأكدش');
          }
          const check = await this.#drive.download(backupName);
          if (!check || check.content !== remoteFile.content) {
            throw new Error('النسخة الاحتياطية على Drive مش مطابقة للخزنة القديمة');
          }
        } catch (e) {
          throw new DriveReplaceError(
            'تعذّر حفظ نسخة احتياطية من خزنة Drive القديمة — ما لمسناش الخزنة الأصلية ولا بيانات الجهاز، اتأكد من النت وحاول تاني',
            { stage: 'backup', backupName, cause: e },
          );
        }
      }

      // (3) Upload this device's full vault (records incl. tombstones,
      // prefs, rec wrap via envelopeExtra) under the current password.
      // expectedRevision guards against the other device writing in
      // between: on conflict we stop — its newer vault is preserved
      // and the pre-replace backup exists.
      const content = await this.#encrypt(this.vault, this.#envelopeExtra);
      try {
        await this.#drive.upload(VAULT_FILE_NAME, content, {
          expectedRevision: remoteFile ? remoteFile.revision : null,
        });
      } catch (e) {
        throw new DriveReplaceError(
          'تعذّر رفع خزنة الجهاز على Drive — بيانات الجهاز زي ما هي'
            + (backupName ? ' والنسخة الاحتياطية من الخزنة القديمة محفوظة على Drive' : ''),
          { stage: 'upload', backupName, cause: e },
        );
      }

      // (4) Verify: re-download, decrypt with the current password,
      // record count (incl. tombstones) must match this device.
      try {
        const back = await this.#drive.download(VAULT_FILE_NAME);
        if (!back) throw new Error('الخزنة الجديدة مش موجودة على Drive بعد الرفع');
        const { vault: remoteVault } = await decryptVault(
          deserializeEnvelope(back.content), this.#password,
        );
        if (!validateVault(remoteVault)
            || remoteVault.records.length !== this.vault.records.length
            || !vaultsEqual(remoteVault, this.vault)) {
          throw new Error('الخزنة الجديدة على Drive مش مطابقة لبيانات الجهاز');
        }
      } catch (e) {
        throw new DriveReplaceError(
          'اترفعت خزنة جديدة على Drive بس التحقق منها ما نجحش — بيانات الجهاز سليمة'
            + (backupName ? ' والنسخة الاحتياطية من الخزنة القديمة محفوظة على Drive' : '')
            + '، ابعت صورة الشاشة دي لسند',
          { stage: 'verify', backupName, cause: e },
        );
      }

      // (5) Device and Drive now agree under the unified password.
      this.#previousPassword = null;
      this.#afterSuccessfulSync(this.vault, {
        baseVersions: Object.fromEntries(
          this.vault.records.map((r) => [r.id, r.version]),
        ),
        conflicts: [],
        prefsConflict: null,
      });
      return {
        status: 'replaced', uploaded: true, backupName,
        recordCount: this.vault.records.length, conflicts: [],
      };
    } catch (e) {
      this.stateMachine.set(SYNC_STATES.ERROR);
      throw e;
    }
  }

  #afterSuccessfulSync(localAfter, result) {
    this.vault = structuredClone(localAfter);
    this.baseVersions = { ...result.baseVersions };
    if (!result.prefsConflict) {
      this.basePrefs = structuredClone(localAfter.prefs);
    }
    this.conflicts = result.conflicts;
    this.prefsConflict = result.prefsConflict || null;
    // Everything except conflicted records is now in agreement with Drive.
    const conflicted = new Set(result.conflicts.map((c) => c.id));
    this.dirty.clear(this.dirty.list().filter((id) => !conflicted.has(id)));
    this.lastSyncAt = this.#now().toISOString();
    if (result.conflicts.length || result.prefsConflict) {
      this.stateMachine.set(SYNC_STATES.CONFLICT);
    } else {
      this.stateMachine.set(
        this.dirty.isEmpty ? SYNC_STATES.SYNCED : SYNC_STATES.WAITING,
      );
    }
  }
}
