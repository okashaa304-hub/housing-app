// Per-record 3-way merge (docs/SYNC_DESIGN.md "Merge algorithm").
//
// The third input besides local/remote is `baseVersions`: for each record
// id, the version both sides agreed on at the last successful sync.
// That is what distinguishes "one side changed" (newer wins) from "both
// sides changed" (conflict — queued for Ahmed, never silent overwrite).
// `version` is the primary ordering; `updatedAt` never decides a winner,
// so a wrong device clock cannot resurrect a tombstone.
//
// Result:
//   status: 'merged' | 'schema-pause'
//   merged:     vault to upload (conflicted records keep the REMOTE copy,
//               so an unresolved conflict never overwrites Drive)
//   localAfter: vault this device keeps locally (conflicted records keep
//               the LOCAL copy until Ahmed picks)
//   conflicts:  [{ id, local, remote, baseVersion }] — either side may be
//               null when the record was purged on that side
//   prefsConflict: null | { local, remote }
//   baseVersions: new base map; conflicted ids keep their old base so the
//               next sync still sees both sides as changed
// Unresolved conflicts block only their own records; everything else in
// `merged` is uploadable immediately.

import {
  SUPPORTED_SCHEMA_VERSION,
  recordContentEqual,
  recordsEqual,
  stableStringify,
} from './records.mjs';

export const SCHEMA_PAUSE_MESSAGE_AR = 'حدّث التطبيق الأول';

function clone(v) {
  return v == null ? v : structuredClone(v);
}

function mergePrefs(localPrefs, remotePrefs, basePrefs) {
  const l = stableStringify(localPrefs || {});
  const r = stableStringify(remotePrefs || {});
  if (l === r) return { merged: clone(localPrefs || {}), localAfter: clone(localPrefs || {}), conflict: null };
  if (basePrefs !== undefined) {
    const b = stableStringify(basePrefs || {});
    if (l === b) return { merged: clone(remotePrefs), localAfter: clone(remotePrefs), conflict: null };
    if (r === b) return { merged: clone(localPrefs), localAfter: clone(localPrefs), conflict: null };
  }
  // Both changed (or no base known): same rule as records — keep remote
  // in the upload, local on this device, surface it, never silently drop.
  return {
    merged: clone(remotePrefs),
    localAfter: clone(localPrefs),
    conflict: { local: clone(localPrefs), remote: clone(remotePrefs) },
  };
}

export function mergeVaults(local, remote, opts = {}) {
  const supported = opts.supportedSchemaVersion ?? SUPPORTED_SCHEMA_VERSION;
  const baseVersions = opts.baseVersions || {};

  // SYNC_DESIGN step 2: remote schema newer than this app understands →
  // pause sync entirely, keep working offline locally, upload nothing.
  if (remote.schemaVersion > supported) {
    return {
      status: 'schema-pause',
      message: SCHEMA_PAUSE_MESSAGE_AR,
      merged: null,
      localAfter: clone(local),
      conflicts: [],
      prefsConflict: null,
      baseVersions: { ...baseVersions },
      stats: { unchanged: 0, copiedFromLocal: 0, copiedFromRemote: 0, conflicts: 0 },
    };
  }

  const localById = new Map(local.records.map((r) => [r.id, r]));
  const remoteById = new Map(remote.records.map((r) => [r.id, r]));
  const ids = new Set([...localById.keys(), ...remoteById.keys()]);

  const mergedRecords = [];
  const localAfterRecords = [];
  const conflicts = [];
  const newBase = {};
  const stats = { unchanged: 0, copiedFromLocal: 0, copiedFromRemote: 0, conflicts: 0 };

  const acceptBoth = (record, source) => {
    mergedRecords.push(clone(record));
    localAfterRecords.push(clone(record));
    newBase[record.id] = record.version;
    if (source === 'local') stats.copiedFromLocal++;
    else if (source === 'remote') stats.copiedFromRemote++;
    else stats.unchanged++;
  };

  const queueConflict = (id, l, r, base) => {
    conflicts.push({ id, local: clone(l) || null, remote: clone(r) || null, baseVersion: base ?? null });
    stats.conflicts++;
    if (r) mergedRecords.push(clone(r)); // upload keeps remote copy
    if (l) localAfterRecords.push(clone(l)); // device keeps local copy
    if (base !== undefined) newBase[id] = base; // still both-changed next time
  };

  for (const id of ids) {
    const l = localById.get(id);
    const r = remoteById.get(id);
    const base = baseVersions[id];

    // Only on one side → copy to the other (tombstones included), unless
    // the base proves the other side already had it and purged it.
    if (l && !r) {
      if (base === undefined) acceptBoth(l, 'local');
      else if (l.version === base) { /* purged remotely; drop locally too */ }
      else queueConflict(id, l, null, base);
      continue;
    }
    if (r && !l) {
      if (base === undefined) acceptBoth(r, 'remote');
      else if (r.version === base) { /* purged locally; drop from upload too */ }
      else queueConflict(id, null, r, base);
      continue;
    }

    // On both sides.
    if (recordsEqual(l, r)) { acceptBoth(l, 'same'); continue; }
    if (l.version === r.version) {
      // Same counter, different content: both edited from the same base.
      if (recordContentEqual(l, r)) acceptBoth(l, 'same');
      else queueConflict(id, l, r, base);
      continue;
    }

    const localChanged = base === undefined || l.version !== base;
    const remoteChanged = base === undefined || r.version !== base;

    if (localChanged && !remoteChanged) { acceptBoth(l, 'local'); continue; }
    if (remoteChanged && !localChanged) { acceptBoth(r, 'remote'); continue; }
    if (!localChanged && !remoteChanged) {
      // Versions differ but neither moved from base — cannot happen with
      // a consistent base; take the higher version defensively.
      acceptBoth(l.version > r.version ? l : r, 'same');
      continue;
    }
    // Both changed since last sync.
    if (recordContentEqual(l, r)) {
      // Converged on identical content: higher version wins, no conflict.
      acceptBoth(l.version >= r.version ? l : r, 'same');
    } else {
      queueConflict(id, l, r, base);
    }
  }

  const prefs = mergePrefs(local.prefs, remote.prefs, opts.basePrefs);
  const schemaVersion = Math.max(local.schemaVersion, remote.schemaVersion);
  // keyWrap (master-key wraps) travels with the vault when present;
  // prefer the remote copy so a recovery phrase set on the other device
  // is not lost.
  const keyWrap = remote.keyWrap !== undefined ? clone(remote.keyWrap) : clone(local.keyWrap);

  const merged = { schemaVersion, records: mergedRecords, prefs: prefs.merged };
  const localAfter = { schemaVersion, records: localAfterRecords, prefs: prefs.localAfter };
  if (keyWrap !== undefined) { merged.keyWrap = keyWrap; localAfter.keyWrap = clone(keyWrap); }

  return {
    status: 'merged',
    message: null,
    merged,
    localAfter,
    conflicts,
    prefsConflict: prefs.conflict,
    baseVersions: newBase,
    stats,
  };
}
