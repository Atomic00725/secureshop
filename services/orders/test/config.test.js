import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import { loadConfig, readSecret } from '../src/config.js';

describe('config', () => {
  it('requires a database password', () => {
    assert.throws(() => loadConfig({}), /DB_PASSWORD/);
  });

  it('prefers *_FILE secrets over plain env vars', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'orders-'));
    const file = path.join(dir, 'db-password');
    fs.writeFileSync(file, 'from-file\n');
    assert.equal(readSecret('DB_PASSWORD', { DB_PASSWORD: 'from-env', DB_PASSWORD_FILE: file }), 'from-file');
  });
});
