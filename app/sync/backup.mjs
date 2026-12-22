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
