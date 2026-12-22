// Record + vault model (see app/README.md "Data model" and
// docs/SYNC_DESIGN.md). Pure functions, browser + Node compatible.
//
// Record: { id, sheet: 'main'|'grievances', data, updatedAt (ISO-8601),
//           version (per-record counter, +1 per edit),
//           deleted (tombstone), deviceId }
// Vault:  { schemaVersion, records: [...incl. tombstones], prefs,
//           keyWrap? } — always AES-GCM ciphertext outside memory.

export const SUPPORTED_SCHEMA_VERSION = 1;
export const SHEETS = Object.freeze(['main', 'grievances']);
export const TOMBSTONE_PURGE_DAYS = 90;

function toIso(now) {
  if (now == null) return new Date().toISOString();
  if (now instanceof Date) return now.toISOString();
  return new Date(now).toISOString();
}

export function newRecordId() {
  return globalThis.crypto.randomUUID();
}

export function createRecord({ sheet = 'main', data = {}, deviceId, now, id } = {}) {
  if (!SHEETS.includes(sheet)) throw new TypeError(`sheet غير معروف: ${sheet}`);
  if (!deviceId) throw new TypeError('deviceId مطلوب');
  return {
    id: id || newRecordId(),
    sheet,
    data: structuredClone(data),
    updatedAt: toIso(now),
    version: 1,
    deleted: false,
    deviceId,
  };
}

/** Edit = new object, version +1. Never mutates the input record. */
export function editRecord(record, patch = {}, { deviceId, now } = {}) {
  return {
    ...structuredClone(record),
    sheet: patch.sheet !== undefined ? patch.sheet : record.sheet,
    data: patch.data !== undefined
      ? structuredClone(patch.data)
      : structuredClone(record.data),
    updatedAt: toIso(now),
    version: record.version + 1,
    deleted: false,
    deviceId: deviceId || record.deviceId,
  };
}

/** Delete = tombstone (version +1) so the deletion propagates on sync
 *  instead of the record resurrecting from the other device. */
export function deleteRecord(record, { deviceId, now } = {}) {
  return {
    ...structuredClone(record),
    updatedAt: toIso(now),
    version: record.version + 1,
    deleted: true,
    deviceId: deviceId || record.deviceId,
  };
}

export function createVault({ records = [], prefs = {}, schemaVersion = SUPPORTED_SCHEMA_VERSION } = {}) {
  return { schemaVersion, records: structuredClone(records), prefs: structuredClone(prefs) };
}

export function validateRecord(r) {
  return !!r && typeof r === 'object'
    && typeof r.id === 'string' && r.id.length > 0
    && SHEETS.includes(r.sheet)
    && r.data !== null && typeof r.data === 'object'
    && typeof r.updatedAt === 'string' && !Number.isNaN(Date.parse(r.updatedAt))
    && Number.isInteger(r.version) && r.version >= 1
    && typeof r.deleted === 'boolean'
    && typeof r.deviceId === 'string' && r.deviceId.length > 0;
}

export function validateVault(v) {
  return !!v && typeof v === 'object'
    && Number.isInteger(v.schemaVersion) && v.schemaVersion >= 1
    && Array.isArray(v.records) && v.records.every(validateRecord)
    && v.prefs !== null && typeof v.prefs === 'object' && !Array.isArray(v.prefs);
}

/** Deterministic JSON (sorted keys) for content comparison. */
export function stableStringify(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(value[k])}`).join(',')}}`;
}

/** Content equality ignores version/updatedAt/deviceId: two sides that
 *  independently made the same edit have converged, not conflicted. */
export function recordContentEqual(a, b) {
  return !!a && !!b
    && a.sheet === b.sheet
    && a.deleted === b.deleted
    && stableStringify(a.data) === stableStringify(b.data);
}

export function recordsEqual(a, b) {
  return stableStringify(a) === stableStringify(b);
}

/** Vault equality ignoring record order (used to skip no-change uploads). */
export function vaultsEqual(a, b) {
  if (!a || !b) return a === b;
  if (a.schemaVersion !== b.schemaVersion) return false;
  if (stableStringify(a.prefs || {}) !== stableStringify(b.prefs || {})) return false;
  const byId = (v) => new Map(v.records.map((r) => [r.id, r]));
  const ma = byId(a);
  const mb = byId(b);
  if (ma.size !== mb.size) return false;
  for (const [id, r] of ma) {
    if (!mb.has(id) || !recordsEqual(r, mb.get(id))) return false;
  }
  return true;
}

/**
 * Tombstone purge rule (SYNC_DESIGN step 4): a tombstone may be dropped
 * only when it is older than 90 days AND every known device has synced
 * past it (lastSyncAtByDevice values all after the tombstone's
 * updatedAt) — otherwise a device that has not seen the deletion yet
 * would re-upload the live record. If no per-device sync info is
 * supplied, the age rule alone decides (caller must know both devices
 * have synced). `version` is the ordering authority; updatedAt is only
 * used here for age, never to resurrect.
 *
 * @returns {{records: object[], purged: object[]}}
 */
export function purgeTombstones(records, { now, lastSyncAtByDevice, maxAgeDays = TOMBSTONE_PURGE_DAYS } = {}) {
  const nowMs = now == null ? Date.now() : new Date(now).getTime();
  const cutoff = nowMs - maxAgeDays * 24 * 60 * 60 * 1000;
  const syncTimes = lastSyncAtByDevice
    ? Object.values(lastSyncAtByDevice).map((t) => new Date(t).getTime())
    : [];
  const kept = [];
  const purged = [];
  for (const r of records) {
    const deletedMs = Date.parse(r.updatedAt);
    const oldEnough = r.deleted && deletedMs < cutoff;
    const allSyncedPast = syncTimes.length === 0
      || syncTimes.every((t) => t > deletedMs);
    if (oldEnough && allSyncedPast) purged.push(r);
    else kept.push(r);
  }
  return { records: kept, purged };
}
