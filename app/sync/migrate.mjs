// Record-model migration between the UI's in-memory store (MEM) and the
// sync vault model (records.mjs). Pure functions, browser + Node.
//
// UI store shape (unchanged from the frozen app):
//   MEM.cust_db_v1    = [ {id:number, name, phone, ad, wa, city, reg,
//                          paid, cert, pass, email, reason, follow,
//                          fcount, _sync?}, ... ]        (live clients)
//   MEM.cust_trash_v1 = [ same shape ]                   (deleted clients)
//   MEM.sync_meta_v1  = { deviceId, baseVersions, dirty, lastSyncAt,
//                         index: {legacyId: {uuid,version,hash,deleted}},
//                         tombstones: [syncRecord] }     (added by sync)
//
// Each UI record gains `_sync: {uuid, version, updatedAt, deleted,
// deviceId, hash}`. The numeric legacy `id` stays untouched (client
// files in IndexedDB are keyed by it); the sync identity is the uuid.
// `hash` is a stable content fingerprint used to detect edits made
// through any UI path (add/edit/import/restore) without patching every
// save site: stampMem() runs on every persist and bumps version only
// when content or deleted-state actually changed.
//
// Backward compatible: imported dummy/legacy vaults have no `_sync`
// and no sync_meta — stampMem assigns uuids at version 1 and creates
// NO tombstones (nothing was ever synced, so nothing can have been
// purged). Tombstones are only created for records that were synced
// before (present in baseVersions) and then disappeared from both
// db and trash (purge), so deletions propagate instead of resurrecting.

import { stableStringify, SUPPORTED_SCHEMA_VERSION } from './records.mjs';

export const DB_KEY = 'cust_db_v1';
export const TRASH_KEY = 'cust_trash_v1';
export const SYNC_META_KEY = 'sync_meta_v1';

const DATA_FIELDS = ['id', 'name', 'phone', 'ad', 'wa', 'city', 'reg',
  'paid', 'cert', 'pass', 'email', 'reason', 'follow', 'fcount'];

export function sheetOfData(data) {
  /* Intentional backward compatibility (eight sheets, 2026-12-25):
     every sheet except grievances syncs as sheet='main' with the ad
     value (exact sheet name or legacy label) preserved in data; the
     grievances sheet (ad containing تظلمات, incl. the renamed
     «التظلمات (9) (2027)») syncs as 'grievances' as before. No new
     sync sheet enum/schema, so old versions validate/merge the vault
     normally and show new-sheet clients under their social sheet
     temporarily; updated devices derive the exact sheet from data.ad
     in the UI (sheetOf in ui/app.js). */
  return String((data && data.ad) || '').includes('تظلمات')
    ? 'grievances' : 'main';
}

export function recordData(uiRecord) {
  const out = {};
  for (const f of DATA_FIELDS) {
    if (uiRecord[f] !== undefined) out[f] = uiRecord[f];
  }
  // Preserve any extra fields the UI may add later, except sync meta.
  for (const k of Object.keys(uiRecord)) {
    if (k !== '_sync' && !(k in out)) out[k] = uiRecord[k];
  }
  return structuredClone(out);
}

export function contentHash(data, deleted) {
  return stableStringify({ data, deleted: !!deleted });
}

function newUuid(uuidFn) {
  if (uuidFn) return uuidFn();
  return globalThis.crypto.randomUUID();
}

export function ensureMeta(mem, { deviceId, uuid } = {}) {
  if (!mem[SYNC_META_KEY] || typeof mem[SYNC_META_KEY] !== 'object') {
    mem[SYNC_META_KEY] = {
      deviceId: deviceId || `device-${newUuid(uuid)}`,
      baseVersions: {},
      dirty: [],
      lastSyncAt: null,
      index: {},
      tombstones: [],
    };
  }
  const meta = mem[SYNC_META_KEY];
  meta.baseVersions = meta.baseVersions || {};
  meta.dirty = meta.dirty || [];
  meta.index = meta.index || {};
  meta.tombstones = meta.tombstones || [];
  if (!meta.deviceId) meta.deviceId = deviceId || `device-${newUuid(uuid)}`;
  return meta;
}

/**
 * Stamp every UI record with sync metadata, bumping version on real
 * changes, and refresh meta.dirty (uuids not yet agreed with Drive).
 * Mutates mem (it is the live store) and returns the meta.
 */
export function stampMem(mem, { now, uuid } = {}) {
  const meta = ensureMeta(mem, { uuid });
  const nowIso = (now ? new Date(now) : new Date()).toISOString();
  const seenLegacy = new Set();
  const seenUuid = new Set();

  const stampList = (list, deleted) => {
    for (const rec of list || []) {
      if (!rec || typeof rec !== 'object') continue;
      const data = recordData(rec);
      const hash = contentHash(data, deleted);
      const legacyKey = String(rec.id);
      seenLegacy.add(legacyKey);
      const prior = rec._sync || meta.index[legacyKey] || null;
      let sync;
      if (!prior || !prior.uuid) {
        sync = {
          uuid: newUuid(uuid), version: 1, updatedAt: nowIso,
          deleted, deviceId: meta.deviceId, hash,
        };
      } else if (prior.hash !== hash || prior.deleted !== deleted) {
        sync = {
          uuid: prior.uuid, version: (prior.version || 1) + 1,
          updatedAt: nowIso, deleted, deviceId: meta.deviceId, hash,
        };
      } else {
        sync = { ...prior, deleted, hash };
      }
      rec._sync = sync;
      seenUuid.add(sync.uuid);
      meta.index[legacyKey] = {
        uuid: sync.uuid, version: sync.version, hash, deleted,
        data, // last known content, for purge tombstones
      };
    }
  };

  stampList(mem[DB_KEY], false);
  stampList(mem[TRASH_KEY], true);

  // Purge detection: previously synced, now in neither list.
  for (const [legacyKey, entry] of Object.entries(meta.index)) {
    if (seenLegacy.has(legacyKey)) continue;
    if (meta.baseVersions[entry.uuid] === undefined) {
      delete meta.index[legacyKey]; // never synced: just forget it
      continue;
    }
    if (!meta.tombstones.some((t) => t.id === entry.uuid)) {
      meta.tombstones.push({
        id: entry.uuid,
        sheet: sheetOfData(entry.data || {}),
        data: { ...(entry.data || {}), __purged: true },
        updatedAt: nowIso,
        version: (entry.version || 1) + 1,
        deleted: true,
        deviceId: meta.deviceId,
      });
    }
    delete meta.index[legacyKey];
  }
  // A tombstone whose record came back (restore/import) is dropped.
  meta.tombstones = meta.tombstones.filter((t) => !seenUuid.has(t.id));

  meta.dirty = dirtyUuids(mem);
  return meta;
}

/** Uuids whose local version differs from the last agreed base. */
export function dirtyUuids(mem) {
  const meta = mem[SYNC_META_KEY] || {};
  const base = meta.baseVersions || {};
  const out = [];
  const check = (uuid, version) => {
    if (base[uuid] !== version) out.push(uuid);
  };
  for (const list of [mem[DB_KEY] || [], mem[TRASH_KEY] || []]) {
    for (const rec of list) {
      if (rec && rec._sync) check(rec._sync.uuid, rec._sync.version);
    }
  }
  for (const t of meta.tombstones || []) check(t.id, t.version);
  return [...new Set(out)];
}

/** UI store -> sync vault (records incl. tombstones, empty prefs:
 *  WhatsApp config / auth are never synced). */
export function memToVault(mem) {
  const meta = ensureMeta(mem);
  const byUuid = new Map();
  const add = (rec, deleted) => {
    if (!rec || !rec._sync) return;
    const data = recordData(rec);
    byUuid.set(rec._sync.uuid, {
      id: rec._sync.uuid,
      sheet: sheetOfData(data),
      data,
      updatedAt: rec._sync.updatedAt,
      version: rec._sync.version,
      deleted,
      deviceId: rec._sync.deviceId || meta.deviceId,
    });
  };
  for (const rec of mem[DB_KEY] || []) add(rec, false);
  for (const rec of mem[TRASH_KEY] || []) add(rec, true);
  for (const t of meta.tombstones) {
    if (!byUuid.has(t.id)) byUuid.set(t.id, structuredClone(t));
  }
  return {
    schemaVersion: SUPPORTED_SCHEMA_VERSION,
    records: [...byUuid.values()],
    prefs: {},
  };
}

/**
 * Sync vault -> UI store. Rebuilds db/trash from records, keeping
 * legacy numeric ids (reassigning only on a genuine cross-device
 * collision between different uuids). Pure tombstones (__purged)
 * stay in meta.tombstones and never reappear in the trash UI.
 * Returns {db, trash, tombstones} without mutating mem.
 */
export function vaultToMemLists(vault, mem) {
  const meta = (mem && mem[SYNC_META_KEY]) || {};
  const db = [];
  const trash = [];
  const tombstones = [];
  const usedLegacy = new Map(); // legacyId -> uuid
  let nextLegacy = Date.now();
  const claimLegacy = (data, uuid) => {
    let id = data.id;
    if (typeof id !== 'number' || !Number.isFinite(id)
        || (usedLegacy.has(id) && usedLegacy.get(id) !== uuid)) {
      id = nextLegacy++;
    }
    usedLegacy.set(id, uuid);
    return id;
  };
  for (const r of vault.records || []) {
    if (r.deleted && r.data && r.data.__purged) {
      tombstones.push(structuredClone(r));
      continue;
    }
    const data = structuredClone(r.data || {});
    delete data.__purged;
    data.id = claimLegacy(data, r.id);
    const ui = {
      ...data,
      _sync: {
        uuid: r.id,
        version: r.version,
        updatedAt: r.updatedAt,
        deleted: !!r.deleted,
        deviceId: r.deviceId,
        hash: contentHash(recordData(data), !!r.deleted),
      },
    };
    (r.deleted ? trash : db).push(ui);
  }
  return { db, trash, tombstones, deviceId: meta.deviceId };
}

/** Apply a merged vault + engine bookkeeping back into the UI store. */
export function applyVaultToMem(mem, vault, { baseVersions, lastSyncAt } = {}) {
  const meta = ensureMeta(mem);
  const { db, trash, tombstones } = vaultToMemLists(vault, mem);
  mem[DB_KEY] = db;
  mem[TRASH_KEY] = trash;
  meta.tombstones = tombstones;
  if (baseVersions) meta.baseVersions = { ...baseVersions };
  if (lastSyncAt !== undefined) meta.lastSyncAt = lastSyncAt;
  meta.index = {};
  for (const rec of [...db, ...trash]) {
    meta.index[String(rec.id)] = {
      uuid: rec._sync.uuid, version: rec._sync.version,
      hash: rec._sync.hash, deleted: rec._sync.deleted,
      data: recordData(rec),
    };
  }
  meta.dirty = dirtyUuids(mem);
  return meta;
}
