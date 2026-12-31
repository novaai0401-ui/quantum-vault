// Tests for the Hybrid suite (0x20) and for refusing reserved suites.
// Run: node --test qv-sdk/test/hybrid.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

import {
  generateKeypair, generateHybridKeypair, issueToken, verifyToken, inspectToken,
  MutationChain, SUITE_IDS, SIG_LEN, HYBRID_SIG_LEN, HYBRID_VK_LEN,
} from '../src/index.mjs';

const plain  = generateKeypair();
const hybrid = generateHybridKeypair();
const other  = generateHybridKeypair();

const issue = (kp, extra = {}) => issueToken({
  signingKey: kp.signingKey, encryptKey: kp.encryptKey,
  chain: new MutationChain(), claims: { sub: 'alice' }, ...extra,
}).tokenBytes;
const verify = (token, kp, extra = {}) => verifyToken({
  token, verifyingKey: kp.verifyingKey, encryptKey: kp.encryptKey,
  chain: new MutationChain(), ...extra,
});

const token = issue(hybrid);
const sigAt = token.length - HYBRID_SIG_LEN;
const flipped = (i) => { const t = token.slice(); t[i] ^= 1; return t; };

test('hybrid token round-trips and is labelled 0x20', () => {
  assert.equal(hybrid.verifyingKey.length, HYBRID_VK_LEN);
  assert.equal(inspectToken(token).suite, 'Hybrid (0x20)');
  assert.deepEqual(verify(token, hybrid).claims, { sub: 'alice' });
});

test('breaking only one of the two signatures is not enough', () => {
  // Splice in a genuine half from an unrelated key: the other half stays valid.
  const mix = (a, b) => {
    const vk = new Uint8Array(HYBRID_VK_LEN);
    vk.set(a.verifyingKey.subarray(0, 2592), 0);
    vk.set(b.verifyingKey.subarray(2592), 2592);
    return vk;
  };
  assert.throws(() => verify(token, hybrid, { verifyingKey: mix(hybrid, other) }), /SIGNATURE_INVALID/);
  assert.throws(() => verify(token, hybrid, { verifyingKey: mix(other, hybrid) }), /SIGNATURE_INVALID/);
  assert.throws(() => verify(flipped(sigAt + 10), hybrid), /SIGNATURE_INVALID/);
  assert.throws(() => verify(flipped(sigAt + SIG_LEN + 10), hybrid), /SIGNATURE_INVALID/);
});

test('stripping the hash-based signature is rejected', () => {
  assert.throws(() => verify(token.slice(0, sigAt + SIG_LEN), hybrid), /SIGNATURE_INVALID/);
});

test('a hybrid key refuses a downgraded token, even one signed by its own ML-DSA half', () => {
  const half = { ...hybrid, signingKey: hybrid.signingKey.slice(0, 4896) };
  assert.throws(() => verify(issue(half), hybrid), /SUITE_MISMATCH/);
  assert.throws(() => verify(token, plain), /SUITE_MISMATCH/);
});

test('header, payload and counter tampering is rejected', () => {
  for (const i of [7, 16, 25, 60, 90, sigAt - 1]) {
    assert.throws(() => verify(flipped(i), hybrid), `byte ${i}`);
  }
});

test('wrong encryption key cannot read claims', () => {
  assert.throws(() => verify(token, hybrid, { encryptKey: other.encryptKey }), /tag/);
});

test('replay on the same chain is rejected', () => {
  const chain = new MutationChain();
  verify(token, hybrid, { chain });
  assert.throws(() => verify(token, hybrid, { chain }), /REPLAY/);
});

test('Dual and Triple can neither be issued nor verified', () => {
  for (const suite of [SUITE_IDS.Dual, SUITE_IDS.Triple]) {
    assert.throws(() => issue(plain, { suite }), /UNSUPPORTED_SUITE/);
    // What older SDKs produced: a real ML-DSA signature under a false label.
    const t = issue(plain);
    t[6] = suite;
    t.set(ml_dsa87.sign(t.slice(0, t.length - SIG_LEN), plain.signingKey), t.length - SIG_LEN);
    assert.throws(() => verify(t, plain), /SUITE_MISMATCH/);
  }
});

test('standard tokens still work unchanged', () => {
  assert.deepEqual(verify(issue(plain), plain).claims, { sub: 'alice' });
});
