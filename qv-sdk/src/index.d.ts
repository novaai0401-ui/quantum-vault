// SPDX-License-Identifier: Apache-2.0
//
// Hand-written TypeScript declarations for @sigvault/sdk.
//
// We deliberately don't auto-generate these because the runtime is .mjs
// and we want the type surface to be the deliberate, audited public API
// — not whatever shape the implementation happens to expose today.
// Internal-only helpers in index.mjs are intentionally NOT declared here.

// ─── Constants ──────────────────────────────────────────────────────────

/** Magic header bytes — `0x51564C54` ('QVLT'). */
export const MAGIC: 0x51564C54;

/** Wire-format version (v3.x). */
export const VERSION: number;

/** Suite registry — values match `suite` byte at token offset 6. */
export const SUITE_IDS: {
  /** ML-DSA-87 (FIPS 204) — NIST PQ level 5. Default. */
  readonly Dilithium5: 0x05;
  /** Reserved — ML-DSA-65, PQ level 3. */
  readonly Dilithium3: 0x02;
  /** Reserved — ML-DSA-44, PQ level 2. */
  readonly Dilithium2: 0x03;
  /** Reserved — Falcon-512. SDK does NOT sign Falcon (yet). See README. */
  readonly Falcon512:  0x10;
  /** Reserved — Falcon-1024. SDK does NOT sign Falcon (yet). See README. */
  readonly Falcon1024: 0x11;
  /** ML-DSA-87 AND SLH-DSA-SHA2-256f; both signatures must verify. */
  readonly Hybrid:     0x20;
  /** Reserved, not implemented. Issue and verify reject it. */
  readonly Dual:       0x09;
  /** Reserved, not implemented. Issue and verify reject it. */
  readonly Triple:     0xFF;
};

/** Token-type registry — values match `tokenType` byte at offset 7. */
export const TOKEN_TYPES: {
  readonly Access:  0x01;
  readonly Refresh: 0x02;
  readonly Service: 0x03;
};

/** ML-DSA-87 signature length in bytes. */
export const SIG_LEN:     4627;
/** ML-DSA-87 verifying-key length in bytes. */
export const VK_LEN:      2592;
/** ML-DSA-87 signing-key seed length in bytes. */
export const SK_SEED_LEN: 32;
/** Hybrid signing-key length in bytes. */
export const HYBRID_SK_LEN:  number;
/** Hybrid verifying-key length in bytes. */
export const HYBRID_VK_LEN:  number;
/** Hybrid signature length in bytes. */
export const HYBRID_SIG_LEN: number;

// ─── Types ──────────────────────────────────────────────────────────────

/** A bag of arbitrary JSON-serialisable claim values keyed by string. */
/**
 * A token's claim map. Wire format is a minimal MessagePack-subset
 * carrying string keys → primitive values:
 *
 *  - At most **15** keys per token.
 *  - Each key and each stringified value is at most **255 bytes**.
 *  - Values must be `string | number | bigint | boolean | null`.
 *    Anything else (objects, arrays, functions, Symbols, undefined)
 *    is rejected at issue time. If you need richer shape, JSON-stringify
 *    it yourself and put the resulting string in.
 *  - All values decode as **strings**. `42` issues fine but verifies as
 *    `"42"`. Re-parse client-side if you need typed reads.
 */
export type Claims = Record<string, string | number | bigint | boolean | null>;

/**
 * Per-key cryptographic chain that prevents token replay.
 *
 *  - `advance()` ratchets the chain forward by one step and returns the new
 *    state hash. Called by `issueToken`.
 *  - `checkTokenCounter(ctr)` throws `REPLAY` if `ctr <= this.counter`.
 *  - `fromState(state, counter)` reconstructs a chain at a known position,
 *    for instance after the server restarts.
 *
 * For SERVERLESS deployments — where the in-memory chain disappears between
 * invocations — use {@link ChainStore} + {@link issueTokenWithStore} +
 * {@link verifyTokenWithStore} instead of touching MutationChain directly.
 * Those wrappers reserve the counter from an external store (Redis,
 * Postgres, DynamoDB, Cloudflare Durable Object) atomically; see the
 * README "Serverless cookbook" for ready-made recipes.
 *
 * Hash function: SHA3-256(prev_state || prev_counter as big-endian u64).
 * Single-writer by design; for horizontal scaling use the server-side
 * Postgres ChainStore (see qv-server/chain-store-postgres.mjs).
 */
export class MutationChain {
  /**
   * @param seed 32-byte chain seed. Defaults to fresh CSPRNG; in
   *             production you almost always want to derive this from
   *             the encrypt key (`encryptKey.slice(0, 32)`) so reload
   *             across restarts is deterministic.
   */
  constructor(seed?: Uint8Array | ArrayBuffer);

  /** Reconstruct a chain at counter `counter` from a known `state`. */
  static fromState(state: Uint8Array | ArrayBuffer, counter: bigint | number): MutationChain;

  /** Advance the chain by one step. Returns the new 32-byte state. */
  advance(): Uint8Array;

  /** Throws `Error('REPLAY: ...')` if `tokenCtr` is not strictly greater than current. */
  checkTokenCounter(tokenCtr: bigint | number): void;

  /**
   * Advance the chain's high-water mark to a specific counter. Called by
   * `verifyToken` after a successful verification so that the same token
   * cannot be verified twice against the same chain instance. Throws if
   * the target is not strictly above the current counter.
   */
  advanceTo(targetCtr: bigint | number): void;

  /** Current counter (number of `advance()` calls so far). */
  readonly counter: bigint;

  /** Current 32-byte chain state. */
  readonly state: Uint8Array;
}

/** Result of `generateKeypair`. */
export interface Keypair {
  /** ML-DSA-87 secret key bytes (full key, ~4896 B). */
  signingKey:   Uint8Array;
  /** ML-DSA-87 verifying key bytes (2592 B). */
  verifyingKey: Uint8Array;
  /** XChaCha20-Poly1305 symmetric key bytes (32 B). */
  encryptKey:   Uint8Array;
}

/** Compression policy for the claims payload. */
export type CompressionMode = 'auto' | true | false;

/** Token-type alias accepted by the issuance helpers. */
export type TokenTypeName = 'access' | 'refresh' | 'service';

/** Parameters for `issueToken`. */
export interface IssueTokenParams {
  /**
   * 32-byte ML-DSA-87 signing-key seed. Canonical name. The alias
   * `signingKey` (used in older docs and some adapters) is also
   * accepted at runtime; either may be provided, not both.
   */
  signingKeySeed?: Uint8Array;
  /** Backward-compat alias for `signingKeySeed`. */
  signingKey?:     Uint8Array;
  /** 32-byte XChaCha20-Poly1305 key. */
  encryptKey:      Uint8Array;
  /** Per-key replay-protection chain (mutated in place). */
  chain:           MutationChain;
  /** Claims to seal into the token. */
  claims:          Claims;
  /** Time-to-live in seconds. Default 3600. */
  ttl?:            number;
  /** Suite byte. Defaults to the signing key's suite; any other value throws. */
  suite?:          number;
  /** Token-type byte. Default `TOKEN_TYPES.Access`. */
  tokenType?:      number;
  /** Optional 32-byte device fingerprint. Defaults to SHA3-256(nonce). */
  deviceFp?:       Uint8Array;
  /**
   * `auto` (default): compress only if it shrinks the bytes.
   * `true`: always compress.
   * `false`: never compress.
   *
   * Compression requires either Node's `node:zlib` (Node) or the
   * `CompressionStream` Web API (browsers, Workers). On runtimes
   * with neither, this falls back to `false` automatically.
   */
  compress?:       CompressionMode;
}

/** Result of `issueToken`. */
export interface IssueTokenResult {
  /** Raw token bytes. */
  tokenBytes: Uint8Array;
  /** Hex-encoded token (the canonical transport form). */
  tokenHex:   string;
}

/** Parameters for `verifyToken`. */
export interface VerifyTokenParams {
  /** Token bytes or hex string. */
  token:        Uint8Array | string;
  /** 2592-byte ML-DSA-87 or 2656-byte Hybrid verifying key. Decides the required suite. */
  verifyingKey: Uint8Array;
  /** 32-byte XChaCha20-Poly1305 key. */
  encryptKey:   Uint8Array;
  /** Per-key chain to enforce replay protection against. */
  chain:        MutationChain;
}

/** Result of a successful `verifyToken`. */
export interface VerifyTokenResult {
  /** Decrypted claims object. */
  claims:       Claims;
  /** Issue timestamp in microseconds since the Unix epoch. */
  issuedAt:     bigint;
  /** TTL in seconds, as recorded in the token. */
  ttl:          number;
  /** Mutation counter the token was issued at. */
  mutationCtr:  bigint;
}

/** Result of `inspectToken`. */
/**
 * Public view of a token's header (no signature verification). String
 * fields use formatted hex/labels rather than raw numbers so the result
 * is operator-readable; for raw bytes deserialise the token yourself.
 */
export interface InspectResult {
  /** `"0x51564C54"` — the MAGIC bytes ('QVLT'). */
  magic:       string;
  /** `"0x0300"` — wire-format version. */
  version:     string;
  /** Suite name + hex, e.g. `"Dilithium5 (0x05)"`. */
  suite:       string;
  /** Token-type name, e.g. `"Access"`. */
  tokenType:   string;
  /** Issued-at microseconds since the Unix epoch (as a string). */
  issuedAt:    string;
  /** TTL with unit, e.g. `"3600s"`. */
  ttl:         string;
  /** Hex-encoded 32-byte nonce. */
  nonce:       string;
  /** Hex-encoded 32-byte device fingerprint. */
  deviceFp:    string;
  /** Mutation counter (as a string — value can exceed Number.MAX_SAFE_INTEGER). */
  mutationCtr: string;
  /** Encrypted payload size, e.g. `"22 bytes (encrypted)"`. */
  payloadLen:  string;
  /** Signature size, e.g. `"4627 bytes"`. */
  sigLen:      string;
  /** Total token byte count. */
  totalBytes:  number;
}

// ─── Functions ──────────────────────────────────────────────────────────

/**
 * Generate a fresh ML-DSA-87 keypair plus a 32-byte XChaCha20 key.
 * Uses the platform CSPRNG (WebCrypto.getRandomValues / Node crypto).
 */
export function generateKeypair(): Keypair;

/**
 * Generate a Hybrid (suite 0x20) key. Tokens carry ~54 KB of signatures and
 * take roughly a second of CPU to sign in pure JS; send them in request bodies.
 */
export function generateHybridKeypair(): Keypair;

/** Suite byte required by a verifying key. Throws on an unknown length. */
export function suiteForVerifyingKey(verifyingKey: Uint8Array): number;

/**
 * Issue a new Sigvault token. The `chain` argument is mutated in place
 * (counter advanced by one). On a runtime without compression support
 * the `compress` option is downgraded to `false`.
 */
export function issueToken(params: IssueTokenParams): IssueTokenResult;

/** Parameters for `issueTokenAt` (stateless / serverless path). */
export interface IssueTokenAtParams extends Omit<IssueTokenParams, 'chain'> {
  /** 32-byte deterministic chain seed (typically derived from `encryptKey.slice(0, 32)`). */
  chainSeed: Uint8Array;
  /**
   * The post-advance counter value the issued token will carry. Caller
   * is responsible for atomically reserving this value in an external
   * store before calling — otherwise replay protection is illusory.
   */
  counter:   bigint | number;
}

/**
 * Stateless issue path for serverless environments (AWS Lambda,
 * Cloudflare Workers, Vercel Functions) where the chain counter is held
 * in an external store. Equivalent to `issueToken` with an explicit
 * `MutationChain.fromState(chainSeed, counter - 1)`, but the signature
 * makes the external-counter contract impossible to forget.
 *
 * See README — "Serverless mode" section.
 */
export function issueTokenAt(params: IssueTokenAtParams): IssueTokenResult;

/**
 * Verify a Sigvault token end-to-end:
 *
 *   1. Wire-format magic + version
 *   2. KOLMOGOROV nonce-entropy floor
 *   3. ML-DSA-87 signature
 *   4. XChaCha20-Poly1305 AEAD on the claims payload
 *   5. MutationChain replay check (token counter > chain counter)
 *
 * Throws on any failure. The chain's counter advances on success.
 */
export function verifyToken(params: VerifyTokenParams): VerifyTokenResult;

/**
 * Decode a token's public header WITHOUT verifying the signature.
 * Useful for debugging and operator tools. Do NOT trust the result.
 */
export function inspectToken(token: Uint8Array | string): InspectResult;

// ─── AEAD primitives (since v4.3.x) ─────────────────────────────────────

/**
 * Encrypt arbitrary bytes with ChaCha20-Poly1305. The nonce must be
 * 32 random bytes, never reused with the same key; the cipher nonce is
 * SHA3-256(nonce)[0..12]. The output is `ciphertext || 16-byte-tag`.
 */
export function encrypt(
  plaintext: Uint8Array,
  key:       Uint8Array,
  nonce:     Uint8Array,
  aad?:      Uint8Array,
): Uint8Array;

/**
 * Inverse of `encrypt`. Throws on AEAD-tag mismatch (tampering, wrong
 * key, wrong nonce, wrong AAD).
 */
export function decrypt(
  ciphertext: Uint8Array,
  key:        Uint8Array,
  nonce:      Uint8Array,
  aad?:       Uint8Array,
): Uint8Array;

// ─── ChainStore (since v4.3.8) ──────────────────────────────────────────

/**
 * Pluggable mutation-counter store for serverless / multi-instance
 * deployments. Implementations back this with Redis INCR, Postgres
 * SELECT…FOR UPDATE, DynamoDB UpdateItem, Cloudflare Durable Objects,
 * etc. See README "Serverless cookbook" for ready-made recipes.
 */
export interface ChainStore {
  /**
   * Atomically reserve the next counter for `keyId`. The store MUST
   * commit the new value to durable storage before this resolves.
   * Subsequent callers (concurrent or sequential) must never receive
   * the same value.
   */
  reserveNext(keyId: string): Promise<bigint>;

  /**
   * Update the verifier-side high-water mark for `keyId` to `counter`.
   * Throws `Error('REPLAY: ...')` if `counter` is not strictly greater
   * than the stored value. Called once per successful token verify.
   */
  observe(keyId: string, counter: bigint | number): Promise<void>;
}

/**
 * Reference single-process in-memory ChainStore. Counters are lost on
 * restart — use this for tests, local dev, and as a template when you
 * implement a production backing store.
 */
export class InMemoryChainStore implements ChainStore {
  reserveNext(keyId: string): Promise<bigint>;
  observe(keyId: string, counter: bigint | number): Promise<void>;
  /** Read-only snapshot of the current high-water mark. */
  current(keyId: string): bigint;
}

/** Parameters for `issueTokenWithStore`. */
export interface IssueTokenWithStoreParams
  extends Omit<IssueTokenAtParams, 'counter' | 'chainSeed'> {
  store: ChainStore;
  keyId: string;
  /** Defaults to encryptKey.slice(0, 32). */
  chainSeed?: Uint8Array;
}

/** Result of `issueTokenWithStore` — includes the counter that was reserved. */
export interface IssueTokenWithStoreResult extends IssueTokenResult {
  counter: bigint;
}

/**
 * Canonical serverless issuance path. Reserves the next counter from
 * the supplied ChainStore (atomic, durable) and then signs against it.
 */
export function issueTokenWithStore(
  params: IssueTokenWithStoreParams,
): Promise<IssueTokenWithStoreResult>;

/** Parameters for `verifyTokenWithStore`. */
export interface VerifyTokenWithStoreParams {
  store:        ChainStore;
  keyId:        string;
  token:        Uint8Array | string;
  verifyingKey: Uint8Array;
  encryptKey:   Uint8Array;
  /** Defaults to encryptKey.slice(0, 32). */
  chainSeed?:   Uint8Array;
}

/**
 * Canonical serverless verification path. Verifies the token, then
 * atomically advances the verifier high-water mark in the ChainStore.
 * Throws `REPLAY` if the token's counter is not strictly above the
 * stored value, AFTER cryptographic verification succeeds.
 */
export function verifyTokenWithStore(
  params: VerifyTokenWithStoreParams,
): Promise<VerifyTokenResult>;

// ─── Re-exports from @noble (since v4.3.x) ──────────────────────────────

/** Cryptographically secure random bytes. Re-export from @noble/hashes. */
export function randomBytes(n: number): Uint8Array;
