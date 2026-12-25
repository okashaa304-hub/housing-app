// In-memory Drive adapter for tests and offline development.
// Two SyncEngines sharing one MockDriveAdapter simulate Ahmed's two
// devices syncing through the same Drive folder. No network, no
// credentials, ciphertext strings only — exactly like the real thing.

import { DRIVE_FOLDER_NAME, RevisionConflictError } from './adapter.mjs';

export class MockDriveAdapter {
  #files = new Map(); // name -> {id, name, content, revision, modifiedAt}
  #counter = 0;
  #now;

  /**
   * Test hook: called (once, if it clears itself) at the start of every
   * upload, before the revision check — use it to simulate the other
   * device writing between our download and upload.
   */
  beforeUpload = null;

  constructor({ now } = {}) {
    this.#now = now || (() => new Date());
    this.folder = { id: 'mock-folder-1', name: DRIVE_FOLDER_NAME };
  }

  #nextRevision() {
    this.#counter++;
    return `rev-${this.#counter}`;
  }

  #write(name, content) {
    const existing = this.#files.get(name);
    const file = {
      id: existing ? existing.id : `mock-file-${this.#counter + 1}`,
      name,
      content,
      revision: this.#nextRevision(),
      modifiedAt: this.#now().toISOString(),
    };
    this.#files.set(name, file);
    return file;
  }

  async ensureFolder() {
    return { ...this.folder };
  }

  async listFiles() {
    return [...this.#files.values()].map(({ content, ...meta }) => ({
      ...meta, size: content.length,
    }));
  }

  async download(name) {
    const f = this.#files.get(name);
    if (!f) return null;
    return { name: f.name, content: f.content, revision: f.revision };
  }

  async upload(name, content, { expectedRevision } = {}) {
    if (this.beforeUpload) await this.beforeUpload(name, content);
    const existing = this.#files.get(name);
    if (expectedRevision === null && existing) throw new RevisionConflictError();
    if (typeof expectedRevision === 'string'
        && (!existing || existing.revision !== expectedRevision)) {
      throw new RevisionConflictError();
    }
    const f = this.#write(name, content);
    return { id: f.id, name: f.name, revision: f.revision, size: content.length };
  }

  async deleteFile(name) {
    return this.#files.delete(name);
  }

  /** Test-only: write bypassing revision checks (the "other device"
   *  racing us, or seeding a pre-existing vault/backup). */
  forceWrite(name, content) {
    const f = this.#write(name, content);
    return { name: f.name, revision: f.revision };
  }
}
