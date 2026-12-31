/**
 * Integration: hybrid keys (ML-DSA-87 + SLH-DSA-SHA2-256f) over HTTP.
 */

import { test, before, after } from 'node:test';
import assert  from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const SERVER = join(dirname(fileURLToPath(import.meta.url)), '..', 'server-sovereign.mjs');
const TOKEN  = 'feedfacecafebabe'.repeat(4);
const port   = 20000 + Math.floor(Math.random() * 40000);
const base   = `http://127.0.0.1:${port}`;
let dir, child;

async function boot() {
  child = spawn(process.execPath, [SERVER], { stdio: 'ignore', env: {
    ...process.env, QV_HOST: '127.0.0.1', PORT: String(port), QV_DATA_DIR: dir,
    QV_ADMIN_TOKEN: TOKEN, QV_MASTER_KEY_HEX: '22'.repeat(32),
    QV_RATE_LIMIT_DISABLED: 'true', QV_AUDIT_ENABLED: 'false', QV_WORKERS: '2',
  } });
  for (let i = 0; i < 150; i++) {
    try { if ((await fetch(`${base}/v3/ready`)).ok) return; } catch {}
    await new Promise(r => setTimeout(r, 80));
  }
  throw new Error('server did not start');
}
async function stop() {
  const gone = once(child, 'exit');
  child.kill('SIGKILL');
  await gone;
}
async function post(path, body) {
  const r = await fetch(base + path, {
    method: 'POST', body: JSON.stringify(body),
    headers: { authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json' },
  });
  return { status: r.status, body: await r.json() };
}

before(async () => { dir = mkdtempSync(join(tmpdir(), 'qv-hybrid-')); await boot(); });
after(async () => { await stop(); rmSync(dir, { recursive: true, force: true }); });

test('hybrid key: issue, verify, stay responsive, survive restart', async () => {
  const kg = await post('/v3/keygen', { suite: 'hybrid' });
  assert.equal(kg.status, 201);
  assert.equal(kg.body.algorithm, 'ML-DSA-87+SLH-DSA-SHA2-256f');
  const { keyId } = kg.body;

  // Concurrent issues get distinct counters; health answers while they sign.
  const pending = Promise.all([1, 2].map(() => post('/v3/token/issue', { keyId, claims: { sub: 'alice' } })));
  let signed = false;
  pending.then(() => { signed = true; });
  await new Promise(r => setTimeout(r, 150));
  assert.equal((await fetch(`${base}/v3/health`)).status, 200);
  assert.equal(signed, false, 'health must answer before signing finishes');

  const issued = await pending;
  for (const r of issued) {
    assert.equal(r.status, 200, JSON.stringify(r.body).slice(0, 200));
    assert.equal(r.body.suite, 'hybrid');
  }
  assert.deepEqual(issued.map(r => r.body.mutationCtr).sort(), [1, 2]);

  const token = issued[0].body.tokenHex;
  const v = await post('/v3/token/verify', { keyId, token });
  assert.equal(v.status, 200);
  assert.equal(v.body.claims.sub, 'alice');
  assert.equal(v.body.ttlSecs, 3600);
  assert.equal((await post('/v3/token/verify-auto', { token })).body.keyId, keyId);
  assert.equal((await post('/v3/token/batch-verify', { items: [{ keyId, token: issued[1].body.tokenB64 }] })).body.summary.valid, 1);

  const bad = token.slice(0, -2) + (token.endsWith('00') ? '01' : '00');
  assert.equal((await post('/v3/token/verify', { keyId, token: bad })).status, 401);

  await stop();
  await boot();
  assert.equal((await post('/v3/token/verify', { keyId, token })).status, 200);
  const again = await post('/v3/token/issue', { keyId, claims: { sub: 'bob' } });
  assert.equal(again.body.mutationCtr, 3);
});

test('suites cannot be mixed, and unimplemented ones are refused', async () => {
  for (const suite of ['dual', 'triple', 'constructor']) {
    const r = await post('/v3/keygen', { suite });
    assert.equal(r.status, 400);
    assert.equal(r.body.error.code, 'INVALID_SUITE');
  }
  const { keyId } = (await post('/v3/keygen', {})).body;
  const r = await post('/v3/token/issue', { keyId, claims: { sub: 'a' }, suite: 'hybrid' });
  assert.equal(r.body.error.code, 'INVALID_SUITE');
  const ok = await post('/v3/token/issue', { keyId, claims: { sub: 'a' }, suite: 'dilithium5' });
  assert.equal((await post('/v3/token/verify', { keyId, token: ok.body.tokenHex })).status, 200);
});
