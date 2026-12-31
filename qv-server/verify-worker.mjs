/**
 * Sigvault v4.1 — batch verify worker
 * =========================================
 * One of N worker threads spawned by server-sovereign.mjs.
 *
 * Message protocol (from main):
 *   { jobId, tokenBytes, verifyingKey, encryptKey, chainStateSeed, chainCtr }
 *   { jobId, op: 'issue', signingKey, encryptKey, counter, claims, ttl, tokenType }
 * Reply:
 *   { jobId, ok: true,  claims, mutationCtr, issuedAt, ttl }
 *   { jobId, ok: true,  tokenBytes }                     (op: 'issue')
 *   { jobId, ok: false, error: string }
 *
 * All key material is transferred as ArrayBuffer (structured-clone zero-copy
 * where possible). The worker holds no global state — each job is independent.
 */
import { parentPort } from 'node:worker_threads';
import { verifyToken, issueTokenAt, MutationChain } from '../qv-sdk/src/index.mjs';

parentPort.on('message', (msg) => {
  const { jobId, tokenBytes, verifyingKey, encryptKey, chainSeed, chainCtr } = msg;
  try {
    if (msg.op === 'issue') {
      const { tokenBytes: issued } = issueTokenAt({
        signingKeySeed: msg.signingKey, encryptKey,
        chainSeed: encryptKey.slice(0, 32), counter: BigInt(msg.counter),
        claims: msg.claims, ttl: msg.ttl, tokenType: msg.tokenType,
      });
      parentPort.postMessage({ jobId, ok: true, tokenBytes: issued });
      return;
    }
    const vchain = MutationChain.fromState(new Uint8Array(chainSeed), BigInt(chainCtr));
    const out = verifyToken({
      token:        new Uint8Array(tokenBytes),
      verifyingKey: new Uint8Array(verifyingKey),
      encryptKey:   new Uint8Array(encryptKey),
      chain:        vchain,
    });
    parentPort.postMessage({
      jobId, ok: true,
      claims: out.claims,
      mutationCtr: Number(out.mutationCtr),
      issuedAt: out.issuedAt,
      ttl: out.ttl,
    });
  } catch (e) {
    parentPort.postMessage({ jobId, ok: false, error: e.message || String(e) });
  }
});

parentPort.postMessage({ ready: true });
