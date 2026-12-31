/**
 * Integration: spoofed client IPs and tampered keystores.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { generateKeypair } from '../../qv-sdk/src/index.mjs';
import { extractClientIp, loadTrustedProxies } from '../ratelimit.mjs';

const SERVER = join(dirname(fileURLToPath(import.meta.url)), '..', 'server-sovereign.mjs');
const TOKEN  = 'feedfacecafebabe'.repeat(4);
const b64    = (u8) => Buffer.from(u8).toString('base64');

async function withDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'qv-hard-'));
  try { await fn(dir); } finally { rmSync(dir, { recursive: true, force: true }); }
}

/** Boot a server; resolves to { base, stop } or { exitCode, stderr } if it refuses to start. */
async function boot(dir, env = {}) {
  const port = 20000 + Math.floor(Math.random() * 40000);
  const base = `http://127.0.0.1:${port}`;
  const child = spawn(process.execPath, [SERVER], { stdio: ['ignore', 'ignore', 'pipe'], env: {
    ...process.env, QV_HOST: '127.0.0.1', PORT: String(port), QV_DATA_DIR: dir,
    QV_ADMIN_TOKEN: TOKEN, QV_MASTER_KEY_HEX: '22'.repeat(32), QV_AUDIT_ENABLED: 'false',
    QV_WORKERS: '0', QV_WRITER_LOCK_DISABLED: 'true', ...env,
  } });
  const exited = once(child, 'exit');
  let stderr = '';
  child.stderr.on('data', (b) => { stderr += b; });
  for (let i = 0; i < 150 && child.exitCode === null; i++) {
    try {
      if ((await fetch(`${base}/v3/ready`)).ok) {
        return { base, stop: async () => { child.kill('SIGKILL'); await exited; } };
      }
    } catch {}
    await new Promise(r => setTimeout(r, 80));
  }
  child.kill('SIGKILL');
  await exited;
  return { exitCode: child.exitCode, stderr };
}
const keygen = (base, headers = {}) => fetch(`${base}/v3/keygen`, {
  method: 'POST', body: '{}', headers: { authorization: `Bearer ${TOKEN}`, ...headers },
});

test('extractClientIp only believes trusted proxies', () => {
  const req = (peer, xff) => ({ socket: { remoteAddress: peer }, headers: xff ? { 'x-forwarded-for': xff } : {} });
  const trusted = loadTrustedProxies({ QV_TRUSTED_PROXY_CIDRS: '10.0.0.0/8' });
  assert.equal(extractClientIp(req('203.0.113.9', '10.1.1.1'), trusted), '203.0.113.9');
  assert.equal(extractClientIp(req('10.0.0.2', '198.51.100.7'), trusted), '198.51.100.7');
  assert.equal(extractClientIp(req('::ffff:10.0.0.2', '198.51.100.7'), trusted), '198.51.100.7');
  assert.equal(extractClientIp(req('10.0.0.2', '1.1.1.1, 198.51.100.7, 10.0.0.3'), trusted), '198.51.100.7');
  assert.equal(extractClientIp(req('10.0.0.2'), trusted), '10.0.0.2');
  assert.equal(extractClientIp(req('10.0.0.2', '1.1.1.1'), loadTrustedProxies({ QV_TRUSTED_PROXY_CIDRS: 'none' })), '10.0.0.2');
  assert.deepEqual(loadTrustedProxies({}), []);
});

test('spoofed X-Forwarded-For cannot pass the admin allowlist', () => withDir(async (dir) => {
  const s = await boot(dir, { QV_ADMIN_ALLOW_CIDRS: '10.0.0.0/8' });
  try {
    assert.equal((await keygen(s.base, { 'x-forwarded-for': '10.1.1.1' })).status, 403);
  } finally { await s.stop(); }
}));

test('by default, a swapped verifying key or planted plaintext key stops the boot', () => withDir(async (dir) => {
  const file = join(dir, 'keystore.json');
  let s = await boot(dir);
  const ids = [(await (await keygen(s.base)).json()).keyId];
  ids.push((await (await fetch(`${s.base}/v3/keygen`, {
    method: 'POST', body: '{"suite":"hybrid"}', headers: { authorization: `Bearer ${TOKEN}` },
  })).json()).keyId);
  await s.stop();

  s = await boot(dir);
  assert.ok(s.base, 'an untouched sealed keystore must load');
  await s.stop();

  const good = readFileSync(file, 'utf8');
  const evil = generateKeypair();
  for (const id of ids) {
    const ks = JSON.parse(good);
    const vk = Buffer.from(ks[id].vk, 'base64');
    vk[vk.length - 1] ^= 1;               // for hybrid this is the SLH-DSA half
    ks[id].vk = b64(vk);
    writeFileSync(file, JSON.stringify(ks));
    s = await boot(dir);
    assert.equal(s.exitCode, 1);
    assert.match(s.stderr, /KEYSTORE_TAMPERED/);
  }

  const ks = JSON.parse(good);
  ks[ids[0]] = { sk: b64(evil.signingKey), vk: b64(evil.verifyingKey), ek: b64(evil.encryptKey), createdAt: 1 };
  writeFileSync(file, JSON.stringify(ks));
  s = await boot(dir);
  assert.equal(s.exitCode, 1);
  assert.match(s.stderr, /KEYSTORE_NOT_SEALED/);

  // The documented upgrade path: opt out once, then the default works again.
  rmSync(join(dir, 'chains'), { recursive: true, force: true });
  s = await boot(dir, { QV_REQUIRE_SEALED_KEYSTORE: 'false' });
  assert.ok(s.base, s.stderr);
  await s.stop();
  assert.equal(JSON.parse(readFileSync(file, 'utf8'))[ids[0]].sealed, true);
  s = await boot(dir);
  assert.ok(s.base, s.stderr);
  await s.stop();
}));
