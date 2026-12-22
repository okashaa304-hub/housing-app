// Sync state machine + offline dirty queue.
// UI labels (SYNC_DESIGN): متزامن / جارٍ المزامنة / في انتظار النت / تعارض
// plus two extra states the design also needs: schema pause
// («حدّث التطبيق الأول») and a generic error.

export const SYNC_STATES = Object.freeze({
  SYNCED: 'synced',
  SYNCING: 'syncing',
  WAITING: 'waiting', // offline edits queued / no connectivity
  CONFLICT: 'conflict',
  PAUSED: 'paused', // remote schema newer than this app
  ERROR: 'error',
});

export const SYNC_STATE_LABELS_AR = Object.freeze({
  synced: 'متزامن',
  syncing: 'جارٍ المزامنة',
  waiting: 'في انتظار النت',
  conflict: 'تعارض',
  paused: 'حدّث التطبيق الأول',
  error: 'حصلت مشكلة في المزامنة',
});

export class SyncStateMachine {
  #state;
  #listeners = new Set();

  constructor(initial = SYNC_STATES.SYNCED) {
    this.#state = initial;
  }

  get state() { return this.#state; }
  get labelAr() { return SYNC_STATE_LABELS_AR[this.#state]; }

  set(next) {
    if (!Object.values(SYNC_STATES).includes(next)) {
      throw new TypeError(`حالة مزامنة غير معروفة: ${next}`);
    }
    if (next === this.#state) return;
    const prev = this.#state;
    this.#state = next;
    for (const fn of this.#listeners) fn(next, prev);
  }

  onChange(fn) {
    this.#listeners.add(fn);
    return () => this.#listeners.delete(fn);
  }
}

/**
 * Offline dirty queue: ids of records edited locally since the last
 * successful sync. Persisted by the storage layer alongside the vault
 * (serialize/deserialize), drained by the engine after a sync uploads
 * them. Conflicted ids stay queued until Ahmed resolves them.
 */
export class DirtyQueue {
  #ids = new Set();

  constructor(ids = []) {
    for (const id of ids) this.#ids.add(id);
  }

  mark(id) { this.#ids.add(id); }
  clear(ids) {
    if (ids === undefined) { this.#ids.clear(); return; }
    for (const id of ids) this.#ids.delete(id);
  }
  has(id) { return this.#ids.has(id); }
  get size() { return this.#ids.size; }
  get isEmpty() { return this.#ids.size === 0; }
  list() { return [...this.#ids]; }
  serialize() { return this.list(); }
  static deserialize(ids) { return new DirtyQueue(ids || []); }
}
