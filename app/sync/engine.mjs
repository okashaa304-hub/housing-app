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
import { backupNameFor, planBackupRotation, BACKUP_KEEP } from './backup.mjs';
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

export class SyncEngine {
  #drive;
  #password;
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
            conflicts: [], restarts,
          };
        }

        const envelope = deserializeEnvelope(remoteFile.content);
        const { vault: remoteVault, masterKeyRaw } = await decryptVault(
          envelope, this.#password,
        );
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
          };
        }

        let backupName = null;
        let uploaded = false;
        if (!vaultsEqual(result.merged, remoteVault)) {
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
