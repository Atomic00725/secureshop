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

  it('refuses to start without a payment key', () => {
    assert.throws(() => loadConfig({ DB_PASSWORD: 'x' }), /PAYMENT_API_KEY/);
  });

  it('reads the payment key from PAYMENT_API_KEY_FILE', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'orders-'));
    const file = path.join(dir, 'payment-api-key');
    fs.writeFileSync(file, 'key-from-vault\n');
    const config = loadConfig({ DB_PASSWORD: 'x', PAYMENT_API_KEY_FILE: file });
    assert.equal(config.paymentApiKey, 'key-from-vault');
  });

  it('prefers *_FILE secrets over plain env vars', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'orders-'));
    const file = path.join(dir, 'db-password');
    fs.writeFileSync(file, 'from-file\n');
    assert.equal(readSecret('DB_PASSWORD', { DB_PASSWORD: 'from-env', DB_PASSWORD_FILE: file }), 'from-file');
  });
});
