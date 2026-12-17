import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity, signPeerMessage, verifyPeerMessage, ReplayGuard, PeerRateLimiter } from '../src/peer-security.js';

test('Ed25519 peer messages verify and bind the node ID to its public key', () => {
  const id = createNodeIdentity();
  const msg = signPeerMessage(id, { type: 'PING', capabilities: ['storage'] }, { now: 1000, nonce: 'a'.repeat(32) });
  assert.equal(verifyPeerMessage(msg, { now: 1000 }).ok, true);
  assert.equal(verifyPeerMessage({ ...msg, payload: { type: 'ADMIN' } }, { now: 1000 }).reason, 'bad-signature');
  assert.equal(verifyPeerMessage({ ...msg, nodeId: 'b'.repeat(64) }, { now: 1000 }).reason, 'identity-mismatch');
});

test('peer verification fails closed when the injected clock is invalid', () => {
  const identity = createNodeIdentity();
  const message = signPeerMessage(identity, { type: 'PING' }, { now: 1000, nonce: 'c'.repeat(32) });
  assert.equal(verifyPeerMessage(message, { now: Number.NaN }).reason, 'invalid-clock');
  assert.equal(verifyPeerMessage(message, { now: Number.POSITIVE_INFINITY }).reason, 'invalid-clock');
});

test('peer verification fails closed when freshness or size policy is invalid', () => {
  const identity = createNodeIdentity();
  const message = signPeerMessage(identity, { type: 'PING' }, { now: 1000, nonce: 'd'.repeat(32) });
  for (const maxClockSkewMs of [Number.NaN, Number.POSITIVE_INFINITY, -1]) {
    assert.equal(verifyPeerMessage(message, { now: 1000, maxClockSkewMs }).reason, 'invalid-verification-options');
  }
  for (const maxBytes of [Number.NaN, Number.POSITIVE_INFINITY, 0, -1, 1.5]) {
    assert.equal(verifyPeerMessage(message, { now: 1000, maxBytes }).reason, 'invalid-verification-options');
  }
  assert.equal(verifyPeerMessage(message, { now: 1000, maxClockSkewMs: 0, maxBytes: 1024 }).ok, true);
});

test('peer messages reject stale and malformed envelopes', () => {
  const id = createNodeIdentity();
  const msg = signPeerMessage(id, { type: 'PING' }, { now: 1000, nonce: 'b'.repeat(32) });
  assert.equal(verifyPeerMessage(msg, { now: 200_000 }).reason, 'stale-timestamp');
  assert.equal(verifyPeerMessage({ ...msg, nonce: 'x' }, { now: 1000 }).reason, 'invalid-nonce');
});

test('replay guard accepts once and rejects duplicates and cache overflow', () => {
  const g = new ReplayGuard({ ttlMs: 100, maxEntries: 1 });
  const m = { nodeId: 'a'.repeat(64), nonce: '1'.repeat(32) };
  assert.equal(g.accept(m, 0), true); assert.equal(g.accept(m, 1), false);
  assert.equal(g.accept({ nodeId: 'b'.repeat(64), nonce: '2'.repeat(32) }, 1), false);
  assert.equal(g.accept({ nodeId: 'b'.repeat(64), nonce: '2'.repeat(32) }, 101), true);
});

test('replay guard membership check never inserts or consumes capacity', () => {
  const g = new ReplayGuard({ ttlMs: 100, maxEntries: 1 });
  const m = { nodeId: 'a'.repeat(64), nonce: '1'.repeat(32) };
  assert.equal(g.has(m), false, 'an unseen message is not a replay');
  assert.equal(g.seen.size, 0, 'checking membership must not insert an entry');
  assert.equal(g.accept(m, 0), true);
  assert.equal(g.has(m), true, 'an accepted message is reported as a replay');
  assert.equal(g.has(null), false);
  assert.equal(g.has({ nodeId: 'a'.repeat(64) }), false);
  // A full cache must not report unseen messages as replays, so callers do not attribute
  // capacity exhaustion to a specific peer.
  assert.equal(g.has({ nodeId: 'b'.repeat(64), nonce: '2'.repeat(32) }), false);
  assert.equal(g.accept({ nodeId: 'b'.repeat(64), nonce: '2'.repeat(32) }, 0), false);
  assert.equal(g.has({ nodeId: 'b'.repeat(64), nonce: '2'.repeat(32) }), false, 'a rejected insertion is not cached');
  assert.equal(g.seen.size, 1, 'membership checks never evict accepted entries');
});

test('token bucket rate-limits a noisy peer and refills gradually', () => {
  let now = 0; const r = new PeerRateLimiter({ capacity: 2, refillPerSecond: 1, now: () => now });
  assert.equal(r.allow('peer'), true); assert.equal(r.allow('peer'), true); assert.equal(r.allow('peer'), false);
  now = 1000; assert.equal(r.allow('peer'), true);
});

test('rate limiter bounds peer cardinality and fails closed when full', () => {
  let now = 0;
  const limiter = new PeerRateLimiter({ capacity: 1, refillPerSecond: 1, maxPeers: 2, idleTtlMs: 100, now: () => now });
  assert.equal(limiter.allow('a'), true);
  assert.equal(limiter.allow('b'), true);
  assert.equal(limiter.allow('c'), false);
  assert.equal(limiter.buckets.size, 2);
  now = 101;
  assert.equal(limiter.allow('c'), true);
  assert.equal(limiter.buckets.size, 1);
});


test('rate limiter expires only oldest idle buckets while preserving recently touched peers', () => {
  let now = 0;
  const limiter = new PeerRateLimiter({ capacity: 10, refillPerSecond: 1, maxPeers: 3, idleTtlMs: 100, now: () => now });
  assert.equal(limiter.allow('older'), true);
  now = 50;
  assert.equal(limiter.allow('newer'), true);
  now = 75;
  assert.equal(limiter.allow('older'), true, 'touching a peer moves its bucket to the newest position');
  now = 151;
  assert.equal(limiter.allow('third'), true);
  assert.equal(limiter.buckets.has('newer'), false, 'the expired oldest bucket is removed');
  assert.equal(limiter.buckets.has('older'), true, 'a recently touched bucket is preserved');
  assert.equal(limiter.buckets.has('third'), true);
});

test('rate limiter fails closed on an invalid clock without corrupting buckets', () => {
  let now = 100;
  const limiter = new PeerRateLimiter({ capacity: 2, refillPerSecond: 1, now: () => now });
  assert.equal(limiter.allow('peer'), true);
  const before = { ...limiter.buckets.get('peer') };
  now = Number.NaN;
  assert.equal(limiter.allow('peer'), false);
  assert.equal(limiter.retryAfterMs('peer'), Infinity);
  assert.deepEqual(limiter.buckets.get('peer'), before);
  assert.equal(limiter.buckets.has('other'), false);
});

test('rate limiter rotates bounded cleanup across maps larger than one sweep batch', () => {
  let now = 0;
  const limiter = new PeerRateLimiter({ capacity: 200, refillPerSecond: 1, maxPeers: 200, idleTtlMs: 100, now: () => now });
  for (let i = 0; i < 130; i++) assert.equal(limiter.allow(`peer-${i}`), true);
  assert.equal(limiter.buckets.size, 130);

  now = 101;
  // One allow() must inspect no more than one 64-entry batch; cleanup continues
  // on subsequent calls rather than making a single frame scan the full map.
  assert.equal(limiter.allow('fresh'), true);
  assert.equal(limiter.buckets.size, 67);
  assert.equal(limiter.allow('fresh'), true);
  assert.equal(limiter.buckets.size, 3);
  assert.equal(limiter.allow('fresh'), true);
  assert.equal(limiter.buckets.size, 1);
  assert.deepEqual([...limiter.buckets.keys()], ['fresh']);
});

test('replay guard expires entries through an ordered heap and rejects invalid clocks', () => {
  const guard = new ReplayGuard({ ttlMs: 10, maxEntries: 3 });
  assert.equal(guard.accept({ nodeId: 'a'.repeat(64), nonce: '1'.repeat(32) }, 100), true);
  assert.equal(guard.accept({ nodeId: 'b'.repeat(64), nonce: '2'.repeat(32) }, 105), true);
  assert.equal(guard.accept({ nodeId: 'c'.repeat(64), nonce: '3'.repeat(32) }, 106), true);
  assert.equal(guard.accept({ nodeId: 'd'.repeat(64), nonce: '4'.repeat(32) }, 107), false, 'cache stays bounded before expiry');
  assert.equal(guard.accept({ nodeId: 'd'.repeat(64), nonce: '4'.repeat(32) }, 110), true, 'the earliest entry expires at its deadline');
  assert.equal(guard.accept({ nodeId: 'e'.repeat(64), nonce: '5'.repeat(32) }, Number.NaN), false);
  assert.equal(guard.accept({ nodeId: 'e'.repeat(64), nonce: '5'.repeat(32) }, Number.MAX_VALUE), false,
    'unsafe finite clocks must not create entries with infinite expiry');
  assert.equal(guard.accept({ nodeId: 'e'.repeat(64), nonce: '5'.repeat(32) }, Number.MAX_SAFE_INTEGER + 1), false,
    'unsafe integer clocks must fail closed');
  assert.equal(guard.accept({ nodeId: 'e'.repeat(64), nonce: '5'.repeat(32) }, Number.MAX_SAFE_INTEGER - 5), false,
    'expiry arithmetic must remain within the safe integer range');
  assert.equal(guard.seen.size, 3);
});

test('rate limiter fails closed on clock rollback without granting duplicate refill', () => {
  let now = 1000;
  const limiter = new PeerRateLimiter({ capacity: 2, refillPerSecond: 1, now: () => now });
  assert.equal(limiter.allow('peer'), true);
  assert.equal(limiter.allow('peer'), true);
  assert.equal(limiter.allow('peer'), false);
  const exhausted = { ...limiter.buckets.get('peer') };

  now = 0;
  assert.equal(limiter.allow('peer'), false, 'a backwards clock must not move the refill baseline');
  assert.equal(limiter.retryAfterMs('peer'), Infinity, 'do not predict refill while the clock is behind');
  assert.deepEqual(limiter.buckets.get('peer'), exhausted, 'rollback must not mutate token state');

  now = 1000;
  assert.equal(limiter.allow('peer'), false, 'catching up to the prior timestamp must not create tokens');
  now = 2000;
  assert.equal(limiter.allow('peer'), true, 'tokens refill after genuinely advancing beyond the prior timestamp');
});

test('signPeerFrame produces a wire frame equivalent to signPeerMessage and reports exact payload size', async () => {
  const { signPeerFrame } = await import('../src/peer-security.js');
  const id = createNodeIdentity();
  const payload = { type: 'CHUNK_DATA', b: [1, 'é"\n', null, true], a: { z: 1, y: 'x'.repeat(1000) } };
  const opts = { now: 5000, nonce: 'c'.repeat(32) };
  const { frame, payloadBytes } = signPeerFrame(id, payload, opts);
  assert.equal(frame.at(-1), 0x0a);
  const parsed = JSON.parse(frame.subarray(0, -1).toString('utf8'));
  const checked = verifyPeerMessage(parsed, { now: 5000 });
  assert.equal(checked.ok, true);
  assert.deepEqual(checked.payload, payload);
  assert.equal(checked.payloadBytes, payloadBytes);
  assert.equal(payloadBytes, Buffer.byteLength(JSON.stringify(payload)));
  const reference = signPeerMessage(id, payload, opts);
  assert.equal(parsed.signature, reference.signature); // Ed25519 is deterministic: identical signed bytes
  assert.deepEqual(Object.keys(parsed).sort(), Object.keys(reference).sort());
  assert.throws(() => signPeerFrame(id, { type: 'X', bad: undefined }, opts), TypeError);
  assert.throws(() => signPeerFrame(id, { type: 'X', big: 'a'.repeat(300 * 1024) }, opts), RangeError);
  // multi-byte text: character count is under the limit but the UTF-8 size is over it
  assert.throws(() => signPeerFrame(id, { type: 'X', t: '€'.repeat(60) }, { ...opts, maxPayloadBytes: 100 }), /too large/);
  // text-assembled frames validate inputs JSON.stringify would silently drop or mangle
  assert.throws(() => signPeerFrame({ ...id, publicKeyPem: undefined }, payload, opts), TypeError);
  assert.throws(() => signPeerFrame(id, payload, { now: 1.5, nonce: 'c'.repeat(32) }), TypeError);
  assert.throws(() => signPeerFrame(id, payload, { now: 5000, nonce: 'not-hex' }), TypeError);
});

test('canonical string fast path is byte-identical to an independent JSON.stringify canonicalisation', async () => {
  const { signPeerFrame } = await import('../src/peer-security.js');
  const { createPublicKey, verify } = await import('node:crypto');
  // Independent reference: plain JSON.stringify for every string, sorted keys. Comparing signPeerFrame
  // against signPeerMessage alone would not catch a fast-path divergence, since both share canonical().
  const referenceCanonical = value => {
    if (value === null || typeof value !== 'object') return JSON.stringify(value);
    if (Array.isArray(value)) return `[${value.map(referenceCanonical).join(',')}]`;
    return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${referenceCanonical(value[k])}`).join(',')}}`;
  };
  const id = createNodeIdentity();
  const samples = [
    'A'.repeat(5000), Buffer.alloc(70_000, 7).toString('base64'),
    'x'.repeat(2000) + '"' + 'y'.repeat(2000), 'x'.repeat(2000) + '\\', 'x'.repeat(2000) + '\n',
    'x'.repeat(2000) + 'é', 'x'.repeat(2000) + '\u007f', 'x'.repeat(2000) + '\ud800', '',
  ];
  for (let i = 0; i < 200; i++) {
    const length = 1024 + Math.floor(Math.random() * 3000);
    samples.push(Array.from({ length }, () => String.fromCharCode(Math.floor(Math.random() * 0x250))).join(''));
  }
  for (const text of samples) {
    const payload = { type: 'T', data: text };
    const { frame, payloadBytes } = signPeerFrame(id, payload, { now: 1, nonce: 'd'.repeat(32), maxPayloadBytes: 1 << 20 });
    const parsed = JSON.parse(frame.subarray(0, -1).toString('utf8'));
    const body = { version: 1, nodeId: id.nodeId, timestamp: 1, nonce: 'd'.repeat(32), payload };
    const expectedBytes = Buffer.from(referenceCanonical(body));
    assert.equal(verify(null, expectedBytes, createPublicKey(id.publicKeyPem), Buffer.from(parsed.signature, 'base64')), true);
    assert.equal(payloadBytes, Buffer.byteLength(referenceCanonical(payload)));
  }
});

test('peer verification pins Ed25519 identity keys and bounds key/signature text', async () => {
  const { generateKeyPairSync, createHash } = await import('node:crypto');
  const identity = createNodeIdentity();
  const message = signPeerMessage(identity, { type: 'PING' }, { now: 1000, nonce: 'e'.repeat(32) });
  assert.equal(verifyPeerMessage(message, { now: 1000 }).ok, true);
  // Oversized key/signature text is refused before parsing/canonicalising.
  assert.equal(verifyPeerMessage({ ...message, publicKeyPem: 'x'.repeat(513) }, { now: 1000 }).reason, 'invalid-envelope');
  assert.equal(verifyPeerMessage({ ...message, signature: 'A'.repeat(129) }, { now: 1000 }).reason, 'invalid-envelope');
  assert.equal(verifyPeerMessage({ ...message, signature: 'not base64!' }, { now: 1000 }).reason, 'invalid-envelope');
  // A non-Ed25519 key is refused even when the nodeId honestly derives from it.
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const nodeId = createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
  assert.equal(verifyPeerMessage({ ...message, publicKeyPem: pem, nodeId }, { now: 1000 }).reason, 'invalid-key-type');
});

test('B9: replay guard snapshot/restore survives a restart inside the window and fails closed on tampering', () => {
  const guard = new ReplayGuard({ ttlMs: 120_000, maxEntries: 10 });
  const message = { nodeId: 'a'.repeat(64), nonce: 'b'.repeat(32) };
  assert.equal(guard.accept(message, 1_000), true);
  const state = JSON.parse(JSON.stringify(guard.snapshot(2_000)));
  const restarted = new ReplayGuard({ ttlMs: 120_000, maxEntries: 10 });
  assert.equal(restarted.restore(state, 3_000), 1);
  assert.equal(restarted.has(message), true);
  assert.equal(restarted.accept(message, 3_000), false, 'replayed frame after restart must be rejected');
  // Expired entries restore as nothing.
  const later = new ReplayGuard({ ttlMs: 120_000, maxEntries: 10 });
  assert.equal(later.restore(state, 200_000), 0);
  // Tampered or implausible state fails closed and leaves the guard empty.
  for (const bad of [
    { version: 2, entries: [] },
    { version: 1, entries: [['not-a-key', 50_000]] },
    { version: 1, entries: [[`${'a'.repeat(64)}:${'b'.repeat(32)}`, 999_999_999]] },
    { version: 1, entries: [[`${'a'.repeat(64)}:${'b'.repeat(32)}`, 50_000], [`${'a'.repeat(64)}:${'b'.repeat(32)}`, 50_000]] },
    { version: 1, entries: Array.from({ length: 11 }, (_, i) => [`${'a'.repeat(64)}:${String(i).padStart(32, '0')}`, 50_000]) }
  ]) {
    const fresh = new ReplayGuard({ ttlMs: 120_000, maxEntries: 10 });
    assert.throws(() => fresh.restore(bad, 3_000), TypeError);
    assert.equal(fresh.seen.size, 0);
  }
  assert.throws(() => restarted.restore(state, 3_000), /empty guard/);
});

test('ReplayGuard rejects unbounded or malformed key parts so snapshots stay restorable', () => {
  const guard = new ReplayGuard({ ttlMs: 120_000, maxEntries: 10 });
  assert.equal(guard.accept({ nodeId: 'a'.repeat(1_000_000), nonce: 'b'.repeat(32) }, 0), false);
  assert.equal(guard.accept({ nodeId: 'a'.repeat(64), nonce: 'b'.repeat(1_000_000) }, 0), false);
  assert.equal(guard.accept({ nodeId: 'A'.repeat(64), nonce: 'b'.repeat(32) }, 0), false);
  assert.equal(guard.accept({ nodeId: 'a'.repeat(64), nonce: 'b'.repeat(31) }, 0), false);
  assert.equal(guard.has({ nodeId: 'a'.repeat(1_000_000), nonce: 'b'.repeat(32) }), false);
  assert.equal(guard.snapshot(0).entries.length, 0, 'rejected parts must not consume capacity');
  const valid = { nodeId: 'a'.repeat(64), nonce: 'b'.repeat(128) };
  assert.equal(guard.accept(valid, 0), true);
  const restored = new ReplayGuard({ ttlMs: 120_000, maxEntries: 10 });
  assert.equal(restored.restore(guard.snapshot(0), 0), 1, 'own snapshot must restore');
});

test('replay and rate-limit configuration ceilings cannot disable bounds', () => {
  assert.throws(() => new ReplayGuard({ maxEntries: 1_000_001 }), /Invalid replay guard limits/);
  assert.throws(() => new ReplayGuard({ ttlMs: 86_400_001 }), /Invalid replay guard limits/);
  assert.ok(new ReplayGuard({ ttlMs: 86_400_000, maxEntries: 1_000_000 }));
  assert.throws(() => new PeerRateLimiter({ maxPeers: 1_000_001 }), /Invalid rate limits/);
  assert.throws(() => new PeerRateLimiter({ capacity: 1_000_001 }), /Invalid rate limits/);
  assert.throws(() => new PeerRateLimiter({ refillPerSecond: 1_000_001 }), /Invalid rate limits/);
  assert.throws(() => new PeerRateLimiter({ idleTtlMs: 7 * 86_400_000 + 1 }), /Invalid rate limits/);
  const limiter = new PeerRateLimiter();
  assert.equal(limiter.retryAfterMs('p'.repeat(257)), Infinity);
  assert.equal(limiter.forget('p'.repeat(257)), false);
});

test('peer canonicalisation fails closed on deep, cyclic and oversized payloads', () => {
  const id = createNodeIdentity();
  let deep = { v: 1 }; for (let i = 0; i < 200; i++) deep = { next: deep };
  assert.throws(() => signPeerMessage(id, deep, { now: 1000 }), /maximum nesting depth/);
  const cyclic = {}; cyclic.self = cyclic;
  assert.throws(() => signPeerMessage(id, cyclic, { now: 1000 }), /maximum nesting depth/);
  assert.throws(() => signPeerMessage(id, { items: Array.from({ length: 100_001 }, (_, i) => i) }, { now: 1000 }),
    /maximum node count/);
  // A forged deeply nested payload is a clean malformed rejection, not a crash.
  const msg = signPeerMessage(id, { ok: true }, { now: 1000 });
  assert.equal(verifyPeerMessage({ ...msg, payload: deep }, { now: 1000 }).ok, false);
  // Legitimate nesting still signs and verifies.
  let ok = { v: 1 }; for (let i = 0; i < 32; i++) ok = { next: ok };
  assert.equal(verifyPeerMessage(signPeerMessage(id, ok, { now: 1000 }), { now: 1000 }).ok, true);
});

test('peer canonicalisation refuses hidden extra fields the signature would not cover', () => {
  const id = createNodeIdentity();
  const hidden = { a: 1 };
  Object.defineProperty(hidden, 'extra', { value: 'x', enumerable: false });
  assert.throws(() => signPeerMessage(id, hidden, { now: 1000 }), /Hidden extra fields/);
  const sym = { a: 1, [Symbol('s')]: 'y' };
  assert.throws(() => signPeerMessage(id, sym, { now: 1000 }), /Hidden extra fields/);
  const arr = [1, 2]; arr.extra = 'z';
  assert.throws(() => signPeerMessage(id, arr, { now: 1000 }), /Hidden extra fields/);
  const nested = { inner: hidden };
  assert.throws(() => signPeerMessage(id, nested, { now: 1000 }), /Hidden extra fields/);
  // A forged message carrying a hidden field is a clean rejection.
  const msg = signPeerMessage(id, { ok: true }, { now: 1000 });
  const forgedPayload = { ok: true };
  Object.defineProperty(forgedPayload, 'extra', { value: 1, enumerable: false });
  assert.equal(verifyPeerMessage({ ...msg, payload: forgedPayload }, { now: 1000 }).ok, false);
  // Plain payloads still sign and verify.
  assert.equal(verifyPeerMessage(signPeerMessage(id, { a: [1, { b: 2 }] }, { now: 1000 }), { now: 1000 }).ok, true);
});

test('replay guard and rate limiter refuse extra presented option fields', () => {
  for (const extra of [{ extra: 1 }, { [Symbol('x')]: 1 }]) {
    assert.throws(() => new ReplayGuard(extra), /Unknown replay guard option/);
    assert.throws(() => new PeerRateLimiter(extra), /Unknown rate limiter option/);
  }
  const hidden = {}; Object.defineProperty(hidden, 'hidden', { value: 1 });
  assert.throws(() => new ReplayGuard(hidden), /Unknown replay guard option/);
  assert.throws(() => new PeerRateLimiter(hidden), /Unknown rate limiter option/);
  assert.ok(new ReplayGuard({ ttlMs: 1000 }));
  assert.ok(new PeerRateLimiter({ capacity: 5 }));
});

test('ReplayGuard opt-in per-peer cap stops one flooding peer denying others (churn/replay)', () => {
  const msg = (peer, n) => ({ nodeId: peer.repeat(64), nonce: n.toString(16).padStart(32, '0') });
  const guard = new ReplayGuard({ ttlMs: 1_000, maxEntries: 10, maxEntriesPerPeer: 3 });
  // Flooding/churning identity fills only its own quota, never the cache.
  for (let n = 0; n < 3; n++) assert.equal(guard.accept(msg('a', n), 0), true);
  assert.equal(guard.accept(msg('a', 3), 0), false);
  // Honest peers keep admission; replay of an accepted frame still rejected.
  assert.equal(guard.accept(msg('b', 0), 0), true);
  assert.equal(guard.accept(msg('b', 0), 0), false);
  assert.equal(guard.has(msg('a', 0)), true);
  // Quota is released only by expiry (no early eviction reopening replay).
  assert.equal(guard.accept(msg('a', 4), 999), false);
  assert.equal(guard.accept(msg('a', 4), 1_000), true);
  // Default stays legacy: no per-peer cap unless opted in.
  const legacy = new ReplayGuard({ ttlMs: 1_000, maxEntries: 10 });
  for (let n = 0; n < 10; n++) assert.equal(legacy.accept(msg('a', n), 0), true);
  assert.equal(legacy.accept(msg('b', 0), 0), false);
  // Invalid opt-in values fail closed at construction.
  for (const bad of [0, -1, 1.5, 11, '3']) {
    assert.throws(() => new ReplayGuard({ maxEntries: 10, maxEntriesPerPeer: bad }), /Invalid replay guard limits/);
  }
  // Restore enforces the cap and rebuilds counts.
  const source = new ReplayGuard({ ttlMs: 1_000, maxEntries: 10, maxEntriesPerPeer: 3 });
  for (let n = 0; n < 3; n++) assert.equal(source.accept(msg('a', n), 0), true);
  const snap = source.snapshot(0);
  const restored = new ReplayGuard({ ttlMs: 1_000, maxEntries: 10, maxEntriesPerPeer: 3 });
  assert.equal(restored.restore(snap, 0), snap.entries.length);
  assert.equal(restored.accept(msg('a', 99), 0), false);
  assert.equal(restored.accept(msg('b', 99), 0), true);
  const overCap = { version: 1, entries: [0, 1, 2, 3].map(n => [`${'c'.repeat(64)}:${n.toString(16).padStart(32, '0')}`, 500]) };
  assert.throws(() => new ReplayGuard({ ttlMs: 1_000, maxEntries: 10, maxEntriesPerPeer: 3 }).restore(overCap, 0),
    /Invalid replay guard snapshot entry/);
});
