#!/usr/bin/env node
/**
 * UI SWAP POINT (build time).
 *
 * If the extracted shared UI exists at ../src/index.html, copy ../src/
 * into ./www/ so electron-builder bundles it. Otherwise keep the dummy
 * placeholder already in ./www/ and say so loudly — the installer then
 * contains placeholder UI only, never client data.
 */
import { cpSync, existsSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const srcDir = join(here, '..', '..', 'src');
const wwwDir = join(here, '..', 'www');

if (existsSync(join(srcDir, 'index.html'))) {
  rmSync(wwwDir, { recursive: true, force: true });
  cpSync(srcDir, wwwDir, { recursive: true });
  console.log('[copy-shell] copied ../src -> www/ (real shared UI)');
} else {
  console.warn(
    '[copy-shell] ../src/index.html not found yet — keeping dummy placeholder in www/.',
  );
}
