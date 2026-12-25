// Dated encrypted backups in the Drive folder (SYNC_DESIGN: written
// before any upload that changes the vault, keep last ~10).
// Naming: backup-YYYY-MM-DD-HHmm.enc  (device-local time, so Ahmed can
// read the date off the filename). Same-minute collisions get a -2, -3…
// suffix instead of overwriting the earlier backup.

export const BACKUP_KEEP = 10;
const BACKUP_RE = /^backup-(\d{4})-(\d{2})-(\d{2})-(\d{2})(\d{2})(?:-(\d+))?\.enc$/;

const pad = (n) => String(n).padStart(2, '0');

export function backupNameFor(date = new Date(), existingNames = []) {
  const d = date instanceof Date ? date : new Date(date);
  const base = `backup-${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
    + `-${pad(d.getHours())}${pad(d.getMinutes())}`;
  const taken = new Set(existingNames);
  if (!taken.has(`${base}.enc`)) return `${base}.enc`;
  for (let i = 2; ; i++) {
    const name = `${base}-${i}.enc`;
    if (!taken.has(name)) return name;
  }
}

export function isBackupName(name) {
  return BACKUP_RE.test(name);
}

/* app19 (Ahmed approved 2026-12-25): before replacing an unopenable
 * Drive vault with this device's data, the old ciphertext is copied
 * verbatim to a clearly named dated file. The name deliberately does
 * NOT match BACKUP_RE, so backup rotation can never delete it — it is
 * the only copy of the old vault and stays until Ahmed removes it. */
const PRE_REPLACE_RE = /^vault-قبل-الاستبدال-\d{4}-\d{2}-\d{2}-\d{4}(?:-\d+)?\.enc$/;

export function preReplaceBackupNameFor(date = new Date(), existingNames = []) {
  const d = date instanceof Date ? date : new Date(date);
  const base = `vault-قبل-الاستبدال-${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
    + `-${pad(d.getHours())}${pad(d.getMinutes())}`;
  const taken = new Set(existingNames);
  if (!taken.has(`${base}.enc`)) return `${base}.enc`;
  for (let i = 2; ; i++) {
    const name = `${base}-${i}.enc`;
    if (!taken.has(name)) return name;
  }
}

export function isPreReplaceBackupName(name) {
  return PRE_REPLACE_RE.test(name);
}

/** Sortable key: chronological, collision suffix as tie-break. */
export function backupSortKey(name) {
  const m = BACKUP_RE.exec(name);
  if (!m) return null;
  const [, y, mo, d, h, mi, suffix] = m;
  return `${y}${mo}${d}${h}${mi}-${String(Number(suffix || 1)).padStart(6, '0')}`;
}

/**
 * Rotation plan: keep the newest `keep` backups, delete the rest.
 * Non-backup names (vault.enc etc.) are ignored, never deleted.
 * @returns {{keep: string[], delete: string[]}} newest-first.
 */
export function planBackupRotation(names, keep = BACKUP_KEEP) {
  const backups = names
    .filter(isBackupName)
    .sort((a, b) => (backupSortKey(a) < backupSortKey(b) ? 1 : -1));
  return {
    keep: backups.slice(0, keep),
    delete: backups.slice(keep),
  };
}
