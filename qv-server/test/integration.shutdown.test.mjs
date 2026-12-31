/**
 * End-to-end test: graceful SIGTERM shutdown.
 * Run: node --test qv-server/test/integration.shutdown.test.mjs
 */

import { test } from 'node:test';
import assert                  from 'node:assert/strict';
import { spawn }               from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { request }             from 'node:http';
import { once }                from 'node:events';
import { tmpdir }              from 'node:os';
import { join, dirname }       from 'node:path';
import { fileURLToPath }       from 'node:url';
import { createHash }          from 'node:crypto';

const __dirname = dirname(fileURLToPath(import.meta.url));
const SERVER    = join(__dirname, '..', 'server-sovereign.mjs');

function waitFor(url, ms = 5000) {
  const deadline = Date.now() + ms;
  return (async function loop() {
    while (Date.now() < deadline) {
      try { const r = await fetch(url); if (r.ok) return true; } catch {}
      await new Promise(r => setTimeout(r, 100));
    }
    throw new Error(`server at ${url} did not come up in ${ms}ms`);
  })();
}

// Node on Windows does not deliver SIGTERM/SIGINT to child processes as real
// signals — it calls TerminateProcess, which bypasses our graceful-shutdown
// handler. Signal-based drain is validated by unit tests; this end-to-end
// test only runs on POSIX platforms where signals behave properly.
const SIGNAL_OK = process.platform !== 'win32';

test('graceful shutdown: finishes in-flight requests, refuses new ones, exits 0', { skip: !SIGNAL_OK && 'signals unsupported on win32' }, async (t) => {
  const dataDir = mkdtempSync(join(tmpdir(), 'qv-sd-'));
  const PORT = 19600 + Math.floor(Math.random() * 300);
  const BASE = `http://127.0.0.1:${PORT}`;
  const TOKEN = 'shutdown-test-admin-token-xxxxxxxx';
  const SHA   = createHash('sha256').update(TOKEN, 'utf8').digest('hex');

  const child = spawn(process.execPath, [SERVER], {
    env: {
      ...process.env,
      QV_PORT:                String(PORT),
      QV_HOST:                '127.0.0.1',
      QV_DATA_DIR:            dataDir,
      QV_ADMIN_TOKEN_SHA256:  SHA,
      QV_WORKERS:             '0',
      QV_AUDIT_STDOUT:        'false',
      QV_SHUTDOWN_TIMEOUT_MS: '2000',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stderr.on('data', b => process.stderr.write(`[server stderr] ${b}`));

  try {
    await waitFor(`${BASE}/v3/health`);

    // Normal health is 200.
    const ok = await fetch(`${BASE}/v3/health`);
    assert.equal(ok.status, 200);
    const okBody = await ok.json();
    assert.ok(['ok', 'ready'].includes(okBody.status), `unexpected status: ${okBody.status}`);

    // Hold a request open across the signal by withholding its body.
    const payload = JSON.stringify({ keyId: 'missing', token: 'aa' });
    const inflight = request(`${BASE}/v3/token/verify`, {
      method: 'POST', agent: false,
      headers: { 'content-type': 'application/json', 'content-length': payload.length },
    });
    const response = once(inflight, 'response');
    inflight.flushHeaders();
    await new Promise(r => setTimeout(r, 300));

    // Listen before signalling, so a fast exit cannot be missed.
    const exited = once(child, 'exit', { signal: AbortSignal.timeout(8000) });
    child.kill('SIGTERM');
    await new Promise(r => setTimeout(r, 300));

    assert.equal(child.exitCode, null, 'must wait for the in-flight request');
    await assert.rejects(fetch(`${BASE}/v3/live`), 'new connections are refused while draining');

    inflight.end(payload);
    const [res] = await response;
    res.resume();
    assert.equal(res.statusCode, 404, 'in-flight request still gets its answer');

    const [code] = await exited;
    assert.equal(code, 0, 'graceful shutdown should exit 0');
  } finally {
    try { child.kill('SIGKILL'); } catch {}
    try { rmSync(dataDir, { recursive: true, force: true }); } catch {}
  }
});
