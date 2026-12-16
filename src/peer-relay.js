// Opt-in relay for outbound-only (behind-NAT) nodes: two nodes that
// cannot accept inbound connections each dial OUT to a reachable relay
// and register; the relay forwards inner envelopes between registered
// sockets. No hole punching, no store-and-forward: an unregistered or
// expired destination is refused, never queued.
//
// Trust: the inner envelope is signed by the origin node and bound to
// the destination nodeId, so the relay cannot forge or retarget a
// message (it verifies sender binding, destination, freshness, replay
// and size before forwarding; the recipient re-verifies all of it and
// only accepts deliveries on its own registered relay socket from the
// relay identity it dialed).
//
// E2E encryption (default in session.send): each registration mints a
// fresh X25519 (+ ML-KEM-768 when the runtime supports it) keypair and
// advertises the public half in an advertisement signed by the node
// identity; the relay stores/serves it but cannot forge or substitute
// it (sender verifies signature, nodeId binding and expiry), only
// withhold it -- and withholding fails closed, never plaintext. The
// payload (type included) is padded to a size bucket and sealed with
// ephemeral-X25519 [+ ML-KEM] -> HKDF-SHA-256 -> AES-256-GCM, AAD
// binding protocol/suite/from/to/recipient-key. The relay then sees
// only sender, destination, timing and padded size. It still sees who
// talks to whom; hiding that graph needs onion routing (future work).
// Plaintext RELAYED envelopes remain accepted for compatibility unless
// the endpoint sets requireE2E; send(..., {encrypt:false}) is the only
// plaintext path and is explicit. Identity creation is free, so
// registration/bandwidth caps only bound one actor's share.
import { createCipheriv, createDecipheriv, createHash, createPublicKey,
  diffieHellman, generateKeyPairSync, hkdfSync, randomBytes } from 'node:crypto';
import nodeCrypto from 'node:crypto';
// encapsulate/decapsulate are absent on older Node: a named import
// would break module load for classical-only users (see
// file-key-sharing.js); hybrid use feature-detects and fails closed.
const { encapsulate, decapsulate } = nodeCrypto;
import { ReplayGuard, signPeerMessage, verifyPeerMessage }
  from './peer-security.js';

export const RELAY_TYPES = Object.freeze(['RELAY_REGISTER',
  'RELAY_REGISTERED', 'RELAY_SEND', 'RELAY_DELIVER', 'RELAY_RESULT',
  'RELAY_KEY_QUERY', 'RELAY_KEY']);
const E2E_PROTOCOL = 'zion-relay-e2e-v1';
const SUITES = Object.freeze(['x25519', 'x25519+ml-kem-768']);
const KEM_CIPHERTEXT_BYTES = 1088;
const PAD_BUCKETS = [1024, 4096, 16384, 65536];
let mlKemCache = null;
export function isRelayMlKemSupported() {
  if (mlKemCache === null) {
    try {
      if (typeof encapsulate !== 'function' || typeof decapsulate !== 'function') throw new Error('no KEM');
      const { publicKey, privateKey } = generateKeyPairSync('ml-kem-768');
      const { sharedKey, ciphertext } = encapsulate(publicKey);
      mlKemCache = ciphertext.length === KEM_CIPHERTEXT_BYTES &&
        decapsulate(privateKey, ciphertext).equals(sharedKey);
      sharedKey.fill(0);
    } catch { mlKemCache = false; }
  }
  return mlKemCache;
}
const keyIdOf = key => createHash('sha256')
  .update(key.export({ type: 'spki', format: 'der' })).digest('hex');
const b64 = (v, bytes) => typeof v === 'string' && v.length <= 200_000 &&
  Buffer.from(v, 'base64').length === bytes &&
  Buffer.from(v, 'base64').toString('base64') === v;
const parseKey = (pem, type, maxLen) => {
  if (typeof pem !== 'string' || pem.length > maxLen) return null;
  try {
    const key = createPublicKey(pem);
    return key.asymmetricKeyType === type ? key : null;
  } catch { return null; }
};
const NODE_ID = /^[a-f0-9]{64}$/;
const REQUEST_ID = /^[a-f0-9]{32}$/;
// Inner payloads may not smuggle control planes through the relay.
const DENIED_INNER = /^(RELAY_|PEER_|ZION_HANDSHAKE)/;

const boundedInt = (v, name, lo, hi) => {
  if (!Number.isSafeInteger(v) || v < lo || v > hi) {
    throw new RangeError(`${name} must be an integer in [${lo}, ${hi}]`);
  }
  return v;
};

/**
 * Validate one inner envelope for `toNodeId`; pure, no replay state.
 * Accepts legacy plaintext RELAYED and sealed RELAYED_E2E; for the
 * latter only shape/sizes are checked here -- the relay cannot (and
 * need not) read the payload, the recipient decrypts and re-checks
 * the inner type against the same control-plane denial.
 */
export function verifyRelayEnvelope(envelope, { toNodeId,
    maxEnvelopeBytes = 128 * 1024, now = Date.now() } = {}) {
  const checked = verifyPeerMessage(envelope,
    { now, maxBytes: maxEnvelopeBytes });
  if (!checked.ok) return Object.freeze({ ok: false, reason: checked.reason });
  const p = checked.payload;
  if (p.toNodeId !== toNodeId) {
    return Object.freeze({ ok: false, reason: 'invalid-relayed-payload' });
  }
  if (p.type === 'RELAYED') {
    if (!p.payload || typeof p.payload !== 'object' || Array.isArray(p.payload) ||
        typeof p.payload.type !== 'string' || DENIED_INNER.test(p.payload.type)) {
      return Object.freeze({ ok: false, reason: 'invalid-relayed-payload' });
    }
    return Object.freeze({ ok: true, encrypted: false,
      fromNodeId: checked.nodeId, payload: p.payload, bytes: checked.payloadBytes });
  }
  if (p.type === 'RELAYED_E2E') {
    const hybrid = p.suite === 'x25519+ml-kem-768';
    const fields = ['type', 'toNodeId', 'suite', 'recipientKeyId',
      'ephemeralPublicKeyPem', 'salt', 'nonce', 'ciphertext', 'tag',
      ...(hybrid ? ['kemCiphertext'] : [])];
    if (!SUITES.includes(p.suite) ||
        Reflect.ownKeys(p).length !== fields.length ||
        Reflect.ownKeys(p).some(k => !fields.includes(k)) ||
        !NODE_ID.test(p.recipientKeyId ?? '') ||
        !parseKey(p.ephemeralPublicKeyPem, 'x25519', 512) ||
        !b64(p.salt, 32) || !b64(p.nonce, 12) || !b64(p.tag, 16) ||
        (hybrid && !b64(p.kemCiphertext, KEM_CIPHERTEXT_BYTES)) ||
        typeof p.ciphertext !== 'string' || p.ciphertext.length < 24 ||
        Buffer.from(p.ciphertext, 'base64').toString('base64') !== p.ciphertext) {
      return Object.freeze({ ok: false, reason: 'invalid-relayed-payload' });
    }
    return Object.freeze({ ok: true, encrypted: true, suite: p.suite,
      fromNodeId: checked.nodeId, sealed: p, bytes: checked.payloadBytes });
  }
  return Object.freeze({ ok: false, reason: 'invalid-relayed-payload' });
}

/**
 * Verify a signed E2E key advertisement for `nodeId`. The relay serves
 * these but cannot forge one: signature + nodeId binding + expiry are
 * checked by the sender, so substitution is detected, withholding is
 * the relay's only move (and send() then fails closed).
 */
export function verifyRelayE2EKey(advertisement, { nodeId, now = Date.now() } = {}) {
  const fail = reason => Object.freeze({ ok: false, reason });
  const checked = verifyPeerMessage(advertisement, { now, maxBytes: 16 * 1024 });
  if (!checked.ok) return fail(checked.reason);
  const p = checked.payload;
  if (checked.nodeId !== nodeId || p.type !== 'RELAY_E2E_KEY' ||
      !Number.isSafeInteger(p.expiresAt) || p.expiresAt <= now ||
      p.expiresAt > now + 3_600_000) return fail('invalid-e2e-key');
  const x25519 = parseKey(p.x25519PublicKeyPem, 'x25519', 512);
  if (!x25519) return fail('invalid-e2e-key');
  let mlKem = null;
  if (p.mlKemPublicKeyPem !== undefined) {
    mlKem = parseKey(p.mlKemPublicKeyPem, 'ml-kem-768', 4096);
    if (!mlKem) return fail('invalid-e2e-key');
  }
  return Object.freeze({ ok: true, nodeId, expiresAt: p.expiresAt,
    recipientKeyId: keyIdOf(x25519), x25519PublicKey: x25519,
    mlKemPublicKey: mlKem, hybrid: mlKem !== null });
}

const e2eAad = ({ suite, fromNodeId, toNodeId, recipientKeyId }) =>
  Buffer.from([E2E_PROTOCOL, suite, fromNodeId, toNodeId, recipientKeyId].join(':'));

/** Seal one payload to a verified recipient key (see header). */
export function sealRelayPayload(identity, key, payload, { now = Date.now() } = {}) {
  const plain = Buffer.from(JSON.stringify(payload));
  const framed = Buffer.alloc(4 + plain.length);
  framed.writeUInt32BE(plain.length, 0); plain.copy(framed, 4);
  const bucket = PAD_BUCKETS.find(b => b >= framed.length) ?? framed.length;
  const padded = Buffer.alloc(bucket); framed.copy(padded);
  const { publicKey: ephPub, privateKey: ephPriv } = generateKeyPairSync('x25519');
  const suite = key.hybrid ? 'x25519+ml-kem-768' : 'x25519';
  if (key.hybrid && !isRelayMlKemSupported()) {
    throw Object.assign(new Error('Recipient advertises ML-KEM-768 but this runtime cannot encapsulate'),
      { code: 'ZION_RELAY_MLKEM_UNSUPPORTED' });
  }
  let ssX; let ssKem; let wrapping;
  try {
    ssX = diffieHellman({ privateKey: ephPriv, publicKey: key.x25519PublicKey });
    let kemCiphertext;
    if (key.hybrid) {
      const enc = encapsulate(key.mlKemPublicKey);
      ssKem = enc.sharedKey; kemCiphertext = enc.ciphertext;
    }
    const salt = randomBytes(32); const nonce = randomBytes(12);
    const ikm = ssKem ? Buffer.concat([ssKem, ssX]) : ssX;
    wrapping = Buffer.from(hkdfSync('sha256', ikm, salt,
      Buffer.from(`${E2E_PROTOCOL}:${suite}`), 32));
    const cipher = createCipheriv('aes-256-gcm', wrapping, nonce);
    cipher.setAAD(e2eAad({ suite, fromNodeId: identity.nodeId,
      toNodeId: key.nodeId, recipientKeyId: key.recipientKeyId }));
    const ciphertext = Buffer.concat([cipher.update(padded), cipher.final()]);
    return signPeerMessage(identity, {
      type: 'RELAYED_E2E', toNodeId: key.nodeId, suite,
      recipientKeyId: key.recipientKeyId,
      ephemeralPublicKeyPem: ephPub.export({ type: 'spki', format: 'pem' }).toString(),
      salt: salt.toString('base64'), nonce: nonce.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
      ...(kemCiphertext ? { kemCiphertext: kemCiphertext.toString('base64') } : {}),
    }, { now });
  } finally { ssX?.fill(0); ssKem?.fill(0); wrapping?.fill(0); padded.fill(0); }
}

/** Open a sealed envelope with the recipient session keypair. */
function openRelayPayload(identity, keypair, verified) {
  const p = verified.sealed;
  const hybrid = p.suite === 'x25519+ml-kem-768';
  if (hybrid && !keypair.mlKemPrivateKey) return null;
  let ssX; let ssKem; let wrapping;
  try {
    ssX = diffieHellman({ privateKey: keypair.x25519PrivateKey,
      publicKey: parseKey(p.ephemeralPublicKeyPem, 'x25519', 512) });
    if (hybrid) ssKem = decapsulate(keypair.mlKemPrivateKey,
      Buffer.from(p.kemCiphertext, 'base64'));
    const ikm = ssKem ? Buffer.concat([ssKem, ssX]) : ssX;
    wrapping = Buffer.from(hkdfSync('sha256', ikm,
      Buffer.from(p.salt, 'base64'),
      Buffer.from(`${E2E_PROTOCOL}:${p.suite}`), 32));
    const decipher = createDecipheriv('aes-256-gcm', wrapping,
      Buffer.from(p.nonce, 'base64'));
    decipher.setAAD(e2eAad({ suite: p.suite, fromNodeId: verified.fromNodeId,
      toNodeId: identity.nodeId, recipientKeyId: p.recipientKeyId }));
    decipher.setAuthTag(Buffer.from(p.tag, 'base64'));
    const padded = Buffer.concat([decipher.update(
      Buffer.from(p.ciphertext, 'base64')), decipher.final()]);
    const len = padded.readUInt32BE(0);
    if (len < 2 || 4 + len > padded.length) return null;
    const payload = JSON.parse(padded.subarray(4, 4 + len).toString('utf8'));
    if (!payload || typeof payload !== 'object' || Array.isArray(payload) ||
        typeof payload.type !== 'string' || DENIED_INNER.test(payload.type)) return null;
    return payload;
  } catch { return null; }
  finally { ssX?.fill(0); ssKem?.fill(0); wrapping?.fill(0); }
}

/**
 * Relay endpoint bound to one node's transport. `sendFrame(socket,
 * payload)` writes a signed outer frame. Options: serve (accept
 * registrations; default false = client only), onRelayMessage
 * ({fromNodeId, payload, relayNodeId, encrypted, suite}), requireE2E
 * (refuse plaintext deliveries; default false), and server limits:
 * maxRegistrations, leaseMs, maxEnvelopeBytes,
 * maxMessagesPerMinute / maxBytesPerMinute (per registered sender),
 * maxInbound{Messages,Bytes}PerMinute (per destination, default 4x
 * sender) and maxGlobal{Messages,Bytes}PerMinute (whole relay,
 * default 16x sender): many in-budget senders cannot flood one
 * destination or the relay's aggregate egress. Budgets survive
 * re-registration/reconnect/lease expiry inside their minute window
 * (bounded map, pruned on registration). Optional
 * authorizeRegistration(nodeId) (sync/async, exact true admits, throw
 * or non-true refuses 'not-admitted' before any slot/budget is
 * allocated; a refused renewal drops the live registration) lets the
 * operator enforce voucher admission, e.g.
 * id => admissionController.isAdmitted(id); admission is re-checked
 * on every send/key-query, so revoking a subject stops its live
 * registration at once. Absent = previous behavior.
 * revokeRegistration(nodeId) drops a live registration immediately,
 * wins over a pending authorizer decision, and tombstones the
 * identity: re-registration is refused 'not-admitted' even with no
 * authorizer or one returning true again. See
 * docs/relay-registration-admission.md,
 * docs/relay-admission-recheck.md and
 * docs/relay-tombstone-register-failover.md.
 */
export function createRelayEndpoint(options = {}) {
  const known = ['identity', 'sendFrame', 'serve', 'onRelayMessage',
    'requireE2E', 'maxRegistrations', 'leaseMs', 'maxEnvelopeBytes',
    'maxMessagesPerMinute', 'maxBytesPerMinute',
    'maxInboundMessagesPerMinute', 'maxInboundBytesPerMinute',
    'maxGlobalMessagesPerMinute', 'maxGlobalBytesPerMinute',
    'authorizeRegistration', 'now', 'revokedNodeIds'];
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) {
    throw new TypeError('Unknown relay endpoint option');
  }
  const { identity, sendFrame, serve = false, requireE2E = false,
    authorizeRegistration = null, revokedNodeIds = null,
    onRelayMessage = async () => {}, now = () => Date.now() } = options;
  if (typeof requireE2E !== 'boolean' ||
      (authorizeRegistration !== null &&
        typeof authorizeRegistration !== 'function')) {
    throw new TypeError('Invalid relay endpoint options');
  }
  if (!identity?.privateKey || !NODE_ID.test(identity.nodeId ?? '')) {
    throw new TypeError('A node identity is required');
  }
  if (typeof sendFrame !== 'function' || typeof onRelayMessage !== 'function' ||
      typeof serve !== 'boolean') throw new TypeError('Invalid relay endpoint options');
  const maxRegistrations = boundedInt(options.maxRegistrations ?? 64,
    'maxRegistrations', 1, 4096);
  const leaseMs = boundedInt(options.leaseMs ?? 60_000, 'leaseMs', 100, 600_000);
  const maxEnvelopeBytes = boundedInt(options.maxEnvelopeBytes ?? 128 * 1024,
    'maxEnvelopeBytes', 1024, 192 * 1024);
  const maxMessagesPerMinute = boundedInt(options.maxMessagesPerMinute ?? 600,
    'maxMessagesPerMinute', 1, 100_000);
  const maxBytesPerMinute = boundedInt(options.maxBytesPerMinute ?? 16 * 1024 * 1024,
    'maxBytesPerMinute', 1024, 1024 * 1024 * 1024);
  const maxInboundMessages = boundedInt(
    options.maxInboundMessagesPerMinute ?? Math.min(4 * maxMessagesPerMinute, 1_000_000),
    'maxInboundMessagesPerMinute', 1, 1_000_000);
  const maxInboundBytes = boundedInt(
    options.maxInboundBytesPerMinute ?? Math.min(4 * maxBytesPerMinute, 16 * 1024 ** 3),
    'maxInboundBytesPerMinute', 1024, 16 * 1024 ** 3);
  const maxGlobalMessages = boundedInt(
    options.maxGlobalMessagesPerMinute ?? Math.min(16 * maxMessagesPerMinute, 1_000_000),
    'maxGlobalMessagesPerMinute', 1, 1_000_000);
  const maxGlobalBytes = boundedInt(
    options.maxGlobalBytesPerMinute ?? Math.min(16 * maxBytesPerMinute, 16 * 1024 ** 3),
    'maxGlobalBytesPerMinute', 1024, 16 * 1024 ** 3);
  // Per-identity minute budgets, retained past socket close / lease
  // expiry / re-registration so reconnecting cannot reset them.
  const budgets = new Map(); // nodeId -> {out, key, inbound} counters
  const maxBudgets = Math.max(512, maxRegistrations * 8);
  const globalBudget = { start: 0, count: 0, bytes: 0 };
  const counter = () => ({ start: 0, count: 0, bytes: 0 });
  const roll = c => {
    if (now() - c.start >= 60_000) { c.start = now(); c.count = 0; c.bytes = 0; }
    return c;
  };
  const over = (c, maxCount, maxBytes, bytes) =>
    roll(c).count + 1 > maxCount || c.bytes + bytes > maxBytes;
  const pruneBudgets = () => {
    for (const [id, b] of budgets) {
      if (!registry.has(id) && [b.out, b.key, b.inbound]
          .every(c => now() - c.start >= 60_000)) budgets.delete(id);
    }
  };

  const registry = new Map(); // nodeId -> {socket, e2eKey, expiresAt, budget}
  // Operator revocations, by epoch: a revoke issued while an async
  // authorizer decision for that nodeId is pending must win over a
  // late `true`. Operator-driven only, so growth is operator-bounded.
  const revocationEpoch = new Map(); // nodeId -> count
  // Optional revokedNodeIds seed/live Set (docs/discovery-relay-tombstone-seeds.md)
  if (revokedNodeIds !== null && (!(revokedNodeIds instanceof Set || Array.isArray(revokedNodeIds)) ||
      revokedNodeIds.size > 4096 || revokedNodeIds.length > 4096 ||
      [...revokedNodeIds].some(id => typeof id !== 'string' || !NODE_ID.test(id)))) {
    throw new TypeError('revokedNodeIds must be an array/Set of at most 4096 node IDs');
  }
  const tombstones = revokedNodeIds instanceof Set ? revokedNodeIds
    : new Set(revokedNodeIds ?? []); // + revokeRegistration, operator-bounded
  const admittedNow = async nodeId => {
    try { return await authorizeRegistration(nodeId) === true; }
    catch { return false; }
  };
  const sessions = new Set(); // client sessions this node holds
  const pending = new Map(); // requestId -> {resolve, socket, expectedNodeId, timer}
  const serverReplay = new ReplayGuard();
  const clientReplay = new ReplayGuard();
  const stats = { registered: 0, forwarded: 0, delivered: 0, refused: 0,
    keyQueries: 0, encryptedDelivered: 0, rateLimited: 0, notAdmitted: 0 };
  // Recipient session keys by recipientKeyId, kept until advertisement
  // expiry so a sender with a just-rotated cached key still delivers;
  // pruned on use, never persisted.
  const keyring = new Map();

  const live = (nodeId) => {
    const entry = registry.get(nodeId);
    if (!entry) return null;
    if (entry.expiresAt <= now() || entry.socket.destroyed) {
      registry.delete(nodeId); return null;
    }
    return entry;
  };
  const pruneRegistry = () => { for (const id of [...registry.keys()]) live(id); };

  const settle = (requestId, socket, nodeId, value) => {
    const p = pending.get(requestId);
    if (!p || p.socket !== socket) return false;
    pending.delete(requestId); clearTimeout(p.timer);
    p.resolve(nodeId === p.expectedNodeId ? value
      : { ok: false, reason: 'identity-mismatch' });
    return true;
  };
  const awaitReply = (requestId, socket, expectedNodeId, timeoutMs) =>
    new Promise(resolve => {
      const timer = setTimeout(() => {
        pending.delete(requestId); resolve({ ok: false, reason: 'timeout' });
      }, timeoutMs);
      timer.unref?.();
      pending.set(requestId, { resolve, socket, expectedNodeId, timer });
    });

  // --- server side -----------------------------------------------------
  async function handleRegister(nodeId, payload, socket) {
    const reply = (ok, extra = {}) => {
      try { sendFrame(socket, { type: 'RELAY_REGISTERED',
        requestId: payload.requestId, ok, ...extra }); } catch { /* dead socket */ }
    };
    if (!REQUEST_ID.test(payload.requestId ?? '')) return;
    if (nodeId === identity.nodeId) { stats.refused++; return reply(false, { reason: 'self-registration' }); }
    if (tombstones.has(nodeId)) {
      // Tombstone wins over absent/admitting authorizer, pre-slot/budget.
      registry.delete(nodeId);
      stats.refused++; stats.notAdmitted++;
      return reply(false, { reason: 'not-admitted' });
    }
    if (authorizeRegistration) {
      const epoch = revocationEpoch.get(nodeId) ?? 0;
      const admitted = await admittedNow(nodeId) && !tombstones.has(nodeId) &&
        (revocationEpoch.get(nodeId) ?? 0) === epoch;
      if (!admitted) {
        // Fail-closed before slot/budget allocation, so refused Sybil
        // identities cannot fill the registry; a refused renewal also
        // drops the live registration instead of serving to lease end.
        registry.delete(nodeId);
        stats.refused++; stats.notAdmitted++;
        return reply(false, { reason: 'not-admitted' });
      }
      if (socket.destroyed) return;
    }
    pruneRegistry(); pruneBudgets();
    const existing = registry.get(nodeId);
    if (!existing && registry.size >= maxRegistrations) {
      stats.refused++; return reply(false, { reason: 'relay-full' });
    }
    if (!budgets.has(nodeId) && budgets.size >= maxBudgets) {
      stats.refused++; return reply(false, { reason: 'relay-full' });
    }
    // Optional signed E2E key advertisement: verified here so a bad
    // one fails registration closed instead of poisoning senders; the
    // relay stores it verbatim and cannot substitute its own.
    let e2eKey = existing?.e2eKey ?? null;
    if (payload.e2eKey !== undefined) {
      const v = verifyRelayE2EKey(payload.e2eKey, { nodeId, now: now() });
      if (!v.ok) { stats.refused++; return reply(false, { reason: 'invalid-e2e-key' }); }
      e2eKey = payload.e2eKey;
    }
    // Newest socket for an identity wins (same key proved by the outer
    // signed frame); the displaced socket simply stops receiving.
    if (!budgets.has(nodeId)) budgets.set(nodeId,
      { out: counter(), key: counter(), inbound: counter() });
    const entry = { socket, e2eKey, expiresAt: now() + leaseMs,
      budget: budgets.get(nodeId) };
    registry.set(nodeId, entry);
    socket.once('close', () => {
      if (registry.get(nodeId)?.socket === socket) registry.delete(nodeId);
    });
    stats.registered++;
    reply(true, { leaseMs, expiresAt: entry.expiresAt });
  }

  async function handleSend(nodeId, payload, socket) {
    const reply = (ok, reason) => {
      try { sendFrame(socket, { type: 'RELAY_RESULT',
        requestId: payload.requestId, ok, ...(reason ? { reason } : {}) }); }
      catch { /* dead socket */ }
    };
    if (!REQUEST_ID.test(payload.requestId ?? '')) return;
    const refuse = reason => { stats.refused++; reply(false, reason); };
    const sender = live(nodeId);
    if (!sender || sender.socket !== socket) return refuse('sender-not-registered');
    if (!NODE_ID.test(payload.toNodeId ?? '') || payload.toNodeId === nodeId) {
      return refuse('invalid-destination');
    }
    let dest = live(payload.toNodeId);
    if (!dest) return refuse('not-registered');
    if (tombstones.has(nodeId) || tombstones.has(payload.toNodeId)) {
      registry.delete(nodeId); registry.delete(payload.toNodeId);
      stats.notAdmitted++;
      return refuse(tombstones.has(nodeId) ? 'not-admitted' : 'not-registered');
    }
    if (authorizeRegistration) {
      // Admission is re-checked per send, not only at registration:
      // revoking a subject in the authorizer stops its live
      // registration at once, without waiting for renewal or a manual
      // revokeRegistration. Checked before verification/replay/budget
      // so a refused send charges nothing. See
      // docs/relay-admission-recheck.md.
      if (!await admittedNow(nodeId)) {
        registry.delete(nodeId);
        stats.notAdmitted++; return refuse('not-admitted');
      }
      if (!await admittedNow(payload.toNodeId)) {
        registry.delete(payload.toNodeId);
        stats.notAdmitted++; return refuse('not-registered');
      }
      // Entries may have been displaced/revoked during the awaits:
      // never forward on a stale registration.
      if (live(nodeId)?.socket !== socket) {
        return refuse('sender-not-registered');
      }
      dest = live(payload.toNodeId);
      if (!dest) return refuse('not-registered');
    }
    // A tombstone landing during the authorizer awaits also wins.
    if (tombstones.has(nodeId) || tombstones.has(payload.toNodeId)) {
      registry.delete(nodeId); registry.delete(payload.toNodeId);
      stats.notAdmitted++;
      return refuse(tombstones.has(nodeId) ? 'not-admitted' : 'not-registered');
    }
    const v = verifyRelayEnvelope(payload.envelope,
      { toNodeId: payload.toNodeId, maxEnvelopeBytes, now: now() });
    if (!v.ok) return refuse(v.reason);
    if (v.fromNodeId !== nodeId) return refuse('sender-mismatch');
    // Stale recipient key: the destination restarted/re-registered
    // with a fresh E2E keypair while the sender still holds the old
    // advertisement in its 30 s cache. Forwarding would report ok
    // and the destination would silently drop the unopenable seal,
    // so refuse before replay/budget charging and let the sender
    // invalidate its cache and retry once with the current key. The
    // relay compares only key ids; it still cannot forge a key.
    if (v.encrypted) {
      const current = dest.e2eKey
        ? verifyRelayE2EKey(dest.e2eKey,
            { nodeId: payload.toNodeId, now: now() }) : null;
      if (!current?.ok) return refuse('e2e-key-unavailable');
      if (v.sealed.recipientKeyId !== current.recipientKeyId) {
        return refuse('recipient-key-stale');
      }
    }
    if (serverReplay.has(payload.envelope)) return refuse('replay');
    // Sender + destination + global fixed-window budgets, all checked
    // before replay-accept and charged together on the forward attempt.
    if (over(sender.budget.out, maxMessagesPerMinute, maxBytesPerMinute, v.bytes) ||
        over(dest.budget.inbound, maxInboundMessages, maxInboundBytes, v.bytes) ||
        over(globalBudget, maxGlobalMessages, maxGlobalBytes, v.bytes)) {
      stats.rateLimited++; return refuse('rate-limited');
    }
    if (!serverReplay.accept(payload.envelope, now())) return refuse('replay');
    for (const c of [sender.budget.out, dest.budget.inbound, globalBudget]) {
      c.count++; c.bytes += v.bytes;
    }
    try {
      sendFrame(dest.socket, { type: 'RELAY_DELIVER', envelope: payload.envelope });
    } catch { return refuse('destination-unreachable'); }
    stats.forwarded++;
    reply(true);
  }

  async function handleKeyQuery(nodeId, payload, socket) {
    const reply = (ok, extra = {}) => {
      try { sendFrame(socket, { type: 'RELAY_KEY',
        requestId: payload.requestId, ok, ...extra }); } catch { /* dead socket */ }
    };
    if (!REQUEST_ID.test(payload.requestId ?? '')) return;
    const sender = live(nodeId);
    if (!sender || sender.socket !== socket) {
      stats.refused++; return reply(false, { reason: 'sender-not-registered' });
    }
    if (tombstones.has(nodeId) ||
        (authorizeRegistration && !await admittedNow(nodeId))) {
      registry.delete(nodeId);
      stats.refused++; stats.notAdmitted++;
      return reply(false, { reason: 'not-admitted' });
    }
    if (live(nodeId)?.socket !== socket) {
      stats.refused++; return reply(false, { reason: 'sender-not-registered' });
    }
    // Own bounded budget (same cap, separate counter): key lookup must
    // not be a free enumeration channel, nor eat the send budget.
    if (over(sender.budget.key, maxMessagesPerMinute, Infinity, 0)) {
      stats.refused++; stats.rateLimited++;
      return reply(false, { reason: 'rate-limited' });
    }
    sender.budget.key.count++; stats.keyQueries++;
    let dest = NODE_ID.test(payload.toNodeId ?? '') ? live(payload.toNodeId) : null;
    if (!dest) return reply(false, { reason: 'not-registered' });
    if (tombstones.has(payload.toNodeId) ||
        (authorizeRegistration && !await admittedNow(payload.toNodeId))) {
      // A revoked destination's key is not served and its registration
      // is dropped, same as on the send path.
      registry.delete(payload.toNodeId);
      stats.notAdmitted++;
      return reply(false, { reason: 'not-registered' });
    }
    dest = live(payload.toNodeId);
    if (!dest) return reply(false, { reason: 'not-registered' });
    if (!dest.e2eKey) return reply(false, { reason: 'e2e-key-unavailable' });
    reply(true, { toNodeId: payload.toNodeId, e2eKey: dest.e2eKey });
  }

  // --- client side -----------------------------------------------------
  async function handleDeliver(nodeId, payload, socket) {
    const session = [...sessions].find(s => s.socket === socket &&
      s.relayNodeId === nodeId && !s.closed);
    if (!session) { stats.refused++; return; } // unsolicited: drop
    const v = verifyRelayEnvelope(payload.envelope,
      { toNodeId: identity.nodeId, maxEnvelopeBytes, now: now() });
    if (!v.ok || (!v.encrypted && requireE2E) ||
        !clientReplay.accept(payload.envelope, now())) {
      stats.refused++; return;
    }
    let inner = v.payload;
    if (v.encrypted) {
      for (const [id, k] of keyring) if (k.expiresAt <= now()) keyring.delete(id);
      const keypair = keyring.get(v.sealed.recipientKeyId);
      inner = keypair ? openRelayPayload(identity, keypair, v) : null;
      if (!inner) { stats.refused++; return; } // unknown key / bad seal: drop
      stats.encryptedDelivered++;
    }
    stats.delivered++;
    await onRelayMessage(Object.freeze({ fromNodeId: v.fromNodeId,
      payload: inner, relayNodeId: nodeId, encrypted: v.encrypted,
      ...(v.encrypted ? { suite: v.suite } : {}) }));
  }

  /** Returns true when the frame was a relay frame (handled/dropped). */
  async function handle(message, socket) {
    const { payload, nodeId } = message;
    switch (payload.type) {
      case 'RELAY_REGISTER':
        if (serve) await handleRegister(nodeId, payload, socket);
        return true;
      case 'RELAY_SEND':
        if (serve) await handleSend(nodeId, payload, socket);
        return true;
      case 'RELAY_REGISTERED':
        settle(payload.requestId, socket, nodeId,
          payload.ok ? { ok: true, leaseMs: payload.leaseMs,
            expiresAt: payload.expiresAt }
            : { ok: false, reason: payload.reason ?? 'registration-refused' });
        return true;
      case 'RELAY_RESULT':
        settle(payload.requestId, socket, nodeId,
          payload.ok ? { ok: true }
            : { ok: false, reason: payload.reason ?? 'relay-refused' });
        return true;
      case 'RELAY_KEY_QUERY':
        if (serve) await handleKeyQuery(nodeId, payload, socket);
        return true;
      case 'RELAY_KEY':
        settle(payload.requestId, socket, nodeId,
          payload.ok ? { ok: true, toNodeId: payload.toNodeId, e2eKey: payload.e2eKey }
            : { ok: false, reason: payload.reason ?? 'e2e-key-unavailable' });
        return true;
      case 'RELAY_DELIVER':
        await handleDeliver(nodeId, payload, socket);
        return true;
      default:
        return false;
    }
  }

  /**
   * Register this node on an already identity-verified relay socket.
   * The session renews at half the lease (keepalive) so a NAT mapping
   * and the registration stay alive; close() stops renewal and drops
   * the socket. send() resolves the relay's verdict -- 'not-registered'
   * means the destination is offline/expired, nothing was queued.
   */
  async function register(socket, relayNodeId,
      { timeoutMs = 5_000, keepalive = true } = {}) {
    boundedInt(timeoutMs, 'timeoutMs', 100, 30_000);
    if (!socket || socket.destroyed || !NODE_ID.test(relayNodeId ?? '')) {
      throw new TypeError('A live relay socket and relay nodeId are required');
    }
    const session = { socket, relayNodeId, closed: false,
      expiresAt: 0, timer: null };
    // Fresh E2E keypair per session: a later session (or a relay that
    // kept old ciphertext) cannot open this session's messages once
    // the advertisement expires and the keyring entry is pruned.
    const x = generateKeyPairSync('x25519');
    const kem = isRelayMlKemSupported() ? generateKeyPairSync('ml-kem-768') : null;
    const recipientKeyId = keyIdOf(x.publicKey);
    const keyCache = new Map(); // toNodeId -> {key, cachedUntil}
    const advertisement = () => {
      const expiresAt = now() + 600_000;
      keyring.set(recipientKeyId, { x25519PrivateKey: x.privateKey,
        mlKemPrivateKey: kem?.privateKey ?? null, expiresAt });
      return signPeerMessage(identity, { type: 'RELAY_E2E_KEY', expiresAt,
        x25519PublicKeyPem: x.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
        ...(kem ? { mlKemPublicKeyPem: kem.publicKey
          .export({ type: 'spki', format: 'pem' }).toString() } : {}) },
        { now: now() });
    };
    const renew = async () => {
      const requestId = randomBytes(16).toString('hex');
      const replyPromise = awaitReply(requestId, socket, relayNodeId, timeoutMs);
      try { sendFrame(socket, { type: 'RELAY_REGISTER', requestId,
        e2eKey: advertisement() }); }
      catch (error) {
        pending.delete(requestId);
        return { ok: false, reason: error?.message ?? 'send-failed' };
      }
      const reply = await replyPromise;
      if (reply.ok) {
        session.expiresAt = reply.expiresAt;
        if (keepalive && !session.closed) {
          clearTimeout(session.timer);
          session.timer = setTimeout(() => { void renew(); },
            Math.max(50, Math.floor((reply.leaseMs ?? leaseMs) / 2)));
          session.timer.unref?.();
        }
      }
      return reply;
    };
    sessions.add(session); // before the ack: a peer may send at once
    const first = await renew();
    if (!first.ok) { sessions.delete(session); socket.destroy();
      return Object.freeze({ ok: false, relayNodeId, reason: first.reason }); }
    socket.once('close', () => { session.closed = true;
      clearTimeout(session.timer); sessions.delete(session); });
    return Object.freeze({
      ok: true, relayNodeId,
      get expiresAt() { return session.expiresAt; },
      get closed() { return session.closed; },
      renew,
      // Fetch+verify the destination's signed E2E key via the relay.
      // Cached briefly; a substituted advertisement fails verification.
      async recipientKey(toNodeId, sendTimeout) {
        const hit = keyCache.get(toNodeId);
        if (hit && hit.cachedUntil > now()) return { key: hit.key };
        const requestId = randomBytes(16).toString('hex');
        const replyPromise = awaitReply(requestId, socket, relayNodeId, sendTimeout);
        try {
          sendFrame(socket, { type: 'RELAY_KEY_QUERY', requestId, toNodeId });
        } catch { pending.delete(requestId);
          return { reason: 'e2e-key-unavailable' }; }
        const reply = await replyPromise;
        if (!reply.ok) return { reason: reply.reason };
        if (reply.toNodeId !== toNodeId) return { reason: 'e2e-key-unavailable' };
        const key = verifyRelayE2EKey(reply.e2eKey, { nodeId: toNodeId, now: now() });
        if (!key.ok) return { reason: 'e2e-key-unavailable' };
        keyCache.set(toNodeId, { key,
          cachedUntil: Math.min(key.expiresAt, now() + 30_000) });
        return { key };
      },
      async send(toNodeId, payload,
          { timeoutMs: sendTimeout = timeoutMs, encrypt = true } = {}) {
        const first = await this.sendOnceAttempt(toNodeId, payload,
          { timeoutMs: sendTimeout, encrypt });
        if (encrypt && !first.ok &&
            first.reason === 'recipient-key-stale') {
          // Destination re-registered with a fresh keypair: drop the
          // cached advertisement and retry exactly once, resealed to
          // the current verified key. A relay lying about staleness
          // costs one bounded key query, never a plaintext downgrade.
          keyCache.delete(toNodeId);
          return this.sendOnceAttempt(toNodeId, payload,
            { timeoutMs: sendTimeout, encrypt });
        }
        return first;
      },
      async sendOnceAttempt(toNodeId, payload,
          { timeoutMs: sendTimeout = timeoutMs, encrypt = true } = {}) {
        boundedInt(sendTimeout, 'timeoutMs', 100, 30_000);
        if (session.closed || socket.destroyed) {
          return Object.freeze({ ok: false, reason: 'relay-session-closed' });
        }
        if (!NODE_ID.test(toNodeId ?? '') || !payload ||
            typeof payload !== 'object' || Array.isArray(payload) ||
            typeof payload.type !== 'string' || DENIED_INNER.test(payload.type)) {
          return Object.freeze({ ok: false, reason: 'invalid-relayed-payload' });
        }
        let envelope;
        try {
          if (encrypt) {
            // Fail closed: no verified recipient key, no send -- never
            // a silent plaintext downgrade.
            const { key, reason } = await this.recipientKey(toNodeId, sendTimeout);
            if (!key) return Object.freeze({ ok: false,
              reason: reason ?? 'e2e-key-unavailable' });
            envelope = sealRelayPayload(identity, key, payload, { now: now() });
          } else {
            envelope = signPeerMessage(identity,
              { type: 'RELAYED', toNodeId, payload }, { now: now() });
          }
        } catch (error) {
          return Object.freeze({ ok: false,
            reason: error?.message ?? 'envelope-too-large' });
        }
        const requestId = randomBytes(16).toString('hex');
        const replyPromise = awaitReply(requestId, socket, relayNodeId, sendTimeout);
        try {
          sendFrame(socket, { type: 'RELAY_SEND', requestId, toNodeId, envelope });
        } catch (error) {
          pending.delete(requestId);
          return Object.freeze({ ok: false,
            reason: error?.message ?? 'send-failed' });
        }
        return Object.freeze(await replyPromise);
      },
      close() {
        session.closed = true; clearTimeout(session.timer);
        sessions.delete(session); socket.destroy();
      },
    });
  }

  return Object.freeze({ handle, register,
    revokeRegistration: nodeId => {
      revocationEpoch.set(nodeId, (revocationEpoch.get(nodeId) ?? 0) + 1);
      if (typeof nodeId === 'string') tombstones.add(nodeId);
      return registry.delete(nodeId);
    },
    stats: () => Object.freeze({ ...stats,
      registrations: (pruneRegistry(), registry.size),
      sessions: sessions.size }) });
}
