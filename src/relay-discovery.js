// Signed relay discovery (docs/PEER_DISCOVERY.md, "Relay discovery").
// A relay signs a capability announcement bound to its own signed peer
// announcement; anyone may carry it (bootstrap, peer exchange), nobody
// can forge or retarget it. The RelayBook bounds Sybil/eclipse share
// (per-subnet, per-introducer, total caps, no eviction of known relays)
// and hands candidates to the existing diversity-capped selection in
// relay-selection.js. Discovery never enables relaying by itself:
// serving/registering stay opt-in (peer-relay.js), and a discovered
// relay is still only dialed after identity verification.
import { createPublicKey, randomBytes, randomInt, sign, verify } from 'node:crypto';
import { verifyPeerAnnouncement } from './peer-discovery.js';
import { selectRelays } from './relay-selection.js';

const FIELDS = ['schemaVersion', 'protocol', 'nodeId', 'announcement',
  'relay', 'issuedAt', 'expiresAt', 'nonce', 'signature'];
const MAX_TTL_MS = 3_600_000;
const MAX_SKEW_MS = 300_000;
export const MAX_RELAY_EXCHANGE = 16;
const NODE_ID = /^[a-f0-9]{64}$/;
const canonical = v => Array.isArray(v) ? `[${v.map(canonical).join(',')}]`
  : v && typeof v === 'object'
    ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`
    : JSON.stringify(v);
const exact = (o, keys) => !!o && typeof o === 'object' && !Array.isArray(o) &&
  Reflect.ownKeys(o).length === keys.length && keys.every(k => Object.hasOwn(o, k));

/**
 * Sign "I serve as a relay at this endpoint". `announcement` is the
 * relay's own peer announcement; the capability expires no later than
 * it. requireE2E advertises that plaintext deliveries are dropped.
 */
export function createRelayAnnouncement({ identity, announcement,
  requireE2E = false, issuedAt = Date.now(), ttlMs = 900_000,
  nonce = randomBytes(16).toString('hex') } = {}) {
  if (!identity?.privateKey || !NODE_ID.test(identity.nodeId ?? '') ||
      announcement?.nodeId !== identity.nodeId ||
      typeof requireE2E !== 'boolean') {
    throw new TypeError('Invalid relay announcement identity');
  }
  if (!Number.isSafeInteger(issuedAt) || issuedAt < 0 ||
      !Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > MAX_TTL_MS ||
      !/^[a-f0-9]{32,128}$/.test(nonce)) {
    throw new RangeError('Invalid relay announcement lifetime');
  }
  // Address policy is the receiver's call; here only shape/signature/time.
  const v = verifyPeerAnnouncement(announcement,
    { now: issuedAt, allowPrivateAddresses: true });
  if (!v.ok) throw new TypeError(`Invalid peer announcement: ${v.reason}`);
  const expiresAt = Math.min(issuedAt + ttlMs, announcement.expiresAt);
  if (expiresAt <= issuedAt) throw new RangeError('Relay announcement already expired');
  const payload = { schemaVersion: 1, protocol: 'zion-relay-announcement-v1',
    nodeId: identity.nodeId, announcement, relay: { serve: true, requireE2E },
    issuedAt, expiresAt, nonce };
  return Object.freeze({ ...payload,
    signature: sign(null, Buffer.from(canonical(payload)), identity.privateKey).toString('base64') });
}

/** Pure verification: shape, embedded announcement, capability, time, signature. */
export function verifyRelayAnnouncement(relayAnn,
    { now = Date.now(), allowPrivateAddresses = false } = {}) {
  const fail = reason => Object.freeze({ ok: false, reason });
  if (!exact(relayAnn, FIELDS) || relayAnn.schemaVersion !== 1 ||
      relayAnn.protocol !== 'zion-relay-announcement-v1' ||
      !NODE_ID.test(relayAnn.nodeId ?? '') ||
      !exact(relayAnn.relay, ['serve', 'requireE2E']) ||
      relayAnn.relay.serve !== true ||
      typeof relayAnn.relay.requireE2E !== 'boolean' ||
      !/^[a-f0-9]{32,128}$/.test(relayAnn.nonce ?? '')) {
    return fail('invalid-relay-announcement');
  }
  if (!Number.isSafeInteger(now) || !Number.isSafeInteger(relayAnn.issuedAt) ||
      !Number.isSafeInteger(relayAnn.expiresAt) ||
      relayAnn.issuedAt > now + MAX_SKEW_MS ||
      relayAnn.expiresAt <= now || relayAnn.expiresAt <= relayAnn.issuedAt ||
      relayAnn.expiresAt - relayAnn.issuedAt > MAX_TTL_MS) {
    return fail('expired-or-time-invalid');
  }
  const embedded = verifyPeerAnnouncement(relayAnn.announcement,
    { now, allowPrivateAddresses });
  if (!embedded.ok) return fail(embedded.reason);
  if (relayAnn.announcement.nodeId !== relayAnn.nodeId) return fail('identity-mismatch');
  if (relayAnn.expiresAt > relayAnn.announcement.expiresAt) {
    return fail('outlives-peer-announcement');
  }
  let publicKey;
  try { publicKey = createPublicKey(relayAnn.announcement.publicKeyPem); }
  catch { return fail('invalid-key'); }
  const sig = typeof relayAnn.signature === 'string' && relayAnn.signature.length <= 128
    ? Buffer.from(relayAnn.signature, 'base64') : null;
  if (!sig || sig.length !== 64 || sig.toString('base64') !== relayAnn.signature) {
    return fail('invalid-signature');
  }
  const { signature: _s, ...payload } = relayAnn;
  let ok = false;
  try { ok = verify(null, Buffer.from(canonical(payload)), publicKey, sig); }
  catch { ok = false; }
  return ok ? Object.freeze({ ok: true, subnet: embedded.subnet,
    announcement: relayAnn.announcement }) : fail('invalid-signature');
}

/**
 * Bounded book of discovered relays. 'pex' entries (learned from an
 * introducer) are capped per subnet and per introducer; operator
 * 'bootstrap'/'direct' entries are cap-exempt, never signature/expiry/
 * address exempt. A full book rejects newcomers instead of evicting.
 */
export class RelayBook {
  #relays = new Map(); // nodeId -> {relayAnn, subnet, introducedBy, source}
  #revoked = new Set(); // operator tombstones (revokeRelay), operator-bounded
  #stats = { accepted: 0, rejected: {} };
  constructor(options = {}) {
    const known = ['maxRelays', 'maxPerSubnet', 'maxPerIntroducer',
      'allowPrivateAddresses', 'selfNodeId', 'now', 'authorizeRelay', 'revokedNodeIds'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !known.includes(k))) {
      throw new TypeError('Unknown relay book option');
    }
    const { maxRelays = 64, maxPerSubnet = 2, maxPerIntroducer = 8,
      allowPrivateAddresses = false, selfNodeId = null,
      now = () => Date.now(), authorizeRelay = null, revokedNodeIds = null } = options;
    for (const [v, name] of [[maxRelays, 'maxRelays'],
        [maxPerSubnet, 'maxPerSubnet'], [maxPerIntroducer, 'maxPerIntroducer']]) {
      if (!Number.isSafeInteger(v) || v < 1 || v > 100_000) {
        throw new RangeError(`Invalid ${name}`);
      }
    }
    if (typeof allowPrivateAddresses !== 'boolean' || typeof now !== 'function' ||
        (authorizeRelay !== null && typeof authorizeRelay !== 'function') ||
        (selfNodeId !== null && !NODE_ID.test(selfNodeId))) {
      throw new TypeError('Invalid relay book option');
    }
    // Optional authorizeRelay(nodeId): synchronous voucher-admission
    // gate (e.g. id => controller.isAdmitted(id)); exact true admits,
    // anything else (false/non-true/Promise/throw) refuses
    // 'not-admitted' before slot/cap accounting, and a relay that
    // stops being admitted is purged on next use. Absent = previous
    // behavior. See docs/relay-discovery-authorizer.md.
    // Optional revokedNodeIds seed/live Set (docs/discovery-relay-tombstone-seeds.md):
    // wins over authorizeRelay ('revoked' pre-slot, prune on use).
    if (revokedNodeIds !== null && (!(revokedNodeIds instanceof Set || Array.isArray(revokedNodeIds)) ||
        revokedNodeIds.size > 4096 || revokedNodeIds.length > 4096 ||
        [...revokedNodeIds].some(id => typeof id !== 'string' || !NODE_ID.test(id)))) {
      throw new TypeError('revokedNodeIds must be an array/Set of at most 4096 node IDs');
    }
    if (revokedNodeIds !== null) {
      this.#revoked = revokedNodeIds instanceof Set ? revokedNodeIds
        : new Set(revokedNodeIds);
    }
    Object.assign(this, { maxRelays, maxPerSubnet, maxPerIntroducer,
      allowPrivateAddresses, selfNodeId, now, authorizeRelay });
  }
  get size() { this.#prune(); return this.#relays.size; }
  get stats() { return Object.freeze({ accepted: this.#stats.accepted,
    rejected: Object.freeze({ ...this.#stats.rejected }) }); }
  #admitted(nodeId) {
    if (!this.authorizeRelay) return true;
    try { return this.authorizeRelay(nodeId) === true; } catch { return false; }
  }
  #prune() {
    const now = this.now();
    for (const [id, e] of this.#relays) {
      if (e.relayAnn.expiresAt <= now || this.#revoked.has(id) ||
          !this.#admitted(id)) this.#relays.delete(id);
    }
  }
  /** Purge a relay now and refuse its future announcements ('revoked'). */
  revokeRelay(nodeId) {
    if (!NODE_ID.test(nodeId ?? '')) throw new TypeError('Invalid nodeId');
    this.#revoked.add(nodeId);
    return this.#relays.delete(nodeId);
  }
  #reject(reason) {
    this.#stats.rejected[reason] = (this.#stats.rejected[reason] ?? 0) + 1;
    return Object.freeze({ accepted: false, reason });
  }
  add(relayAnn, { introducedBy = null, source = 'pex' } = {}) {
    if (!['bootstrap', 'direct', 'pex'].includes(source)) {
      throw new TypeError('Invalid source');
    }
    if (source === 'pex' && !NODE_ID.test(introducedBy ?? '')) {
      return this.#reject('missing-introducer');
    }
    const v = verifyRelayAnnouncement(relayAnn,
      { now: this.now(), allowPrivateAddresses: this.allowPrivateAddresses });
    if (!v.ok) return this.#reject(v.reason);
    if (relayAnn.nodeId === this.selfNodeId) return this.#reject('self');
    if (this.#revoked.has(relayAnn.nodeId)) return this.#reject('revoked');
    if (!this.#admitted(relayAnn.nodeId)) {
      this.#relays.delete(relayAnn.nodeId); // revocation drops the live entry
      return this.#reject('not-admitted');
    }
    this.#prune();
    const existing = this.#relays.get(relayAnn.nodeId);
    if (existing) {
      const cur = existing.relayAnn;
      if (relayAnn.issuedAt < cur.issuedAt) return this.#reject('stale-rollback');
      if (relayAnn.issuedAt === cur.issuedAt) {
        const same = relayAnn.announcement.host === cur.announcement.host &&
          relayAnn.announcement.port === cur.announcement.port &&
          relayAnn.relay.requireE2E === cur.relay.requireE2E;
        return same ? Object.freeze({ accepted: true, reason: 'duplicate' })
          : this.#reject('conflicting-announcement');
      }
    } else if (this.#relays.size >= this.maxRelays) {
      return this.#reject('book-full');
    }
    if (source === 'pex') {
      let inSubnet = 0; let fromIntroducer = 0;
      for (const e of this.#relays.values()) {
        if (e.relayAnn.nodeId === relayAnn.nodeId) continue;
        if (e.subnet === v.subnet) inSubnet++;
        if (e.introducedBy === introducedBy) fromIntroducer++;
      }
      if (inSubnet >= this.maxPerSubnet) return this.#reject('subnet-cap');
      if (fromIntroducer >= this.maxPerIntroducer) {
        return this.#reject('introducer-cap');
      }
    }
    this.#relays.set(relayAnn.nodeId, {
      relayAnn: Object.freeze({ ...relayAnn,
        announcement: Object.freeze({ ...relayAnn.announcement }),
        relay: Object.freeze({ ...relayAnn.relay }) }),
      subnet: v.subnet, introducedBy: source === 'pex' ? introducedBy : null,
      source });
    this.#stats.accepted++;
    return Object.freeze({ accepted: true, reason: existing ? 'updated' : 'added' });
  }
  get(nodeId) { this.#prune(); return this.#relays.get(nodeId)?.relayAnn ?? null; }
  /** Diverse relay announcements to share: shuffle, round-robin subnets. */
  list(count = 8, { excludeNodeIds = [] } = {}) {
    this.#prune();
    if (!Number.isSafeInteger(count) || count < 0) throw new RangeError('Invalid count');
    const exclude = new Set(excludeNodeIds);
    const bySubnet = new Map();
    for (const e of this.#relays.values()) {
      if (exclude.has(e.relayAnn.nodeId)) continue;
      if (!bySubnet.has(e.subnet)) bySubnet.set(e.subnet, []);
      bySubnet.get(e.subnet).push(e.relayAnn);
    }
    const shuffle = a => { for (let i = a.length - 1; i > 0; i--) {
      const j = randomInt(i + 1); [a[i], a[j]] = [a[j], a[i]]; } return a; };
    const groups = shuffle([...bySubnet.values()].map(shuffle));
    const out = [];
    while (out.length < count && groups.some(g => g.length)) {
      for (const g of groups) { if (g.length && out.length < count) out.push(g.pop()); }
    }
    return out;
  }
  /** Candidates for relay-selection.js selectRelays()/relayFailover(). */
  candidates({ requireE2E = false } = {}) {
    this.#prune();
    return Object.freeze([...this.#relays.values()]
      .filter(e => !requireE2E || e.relayAnn.relay.requireE2E)
      .map(e => Object.freeze({ announcement: e.relayAnn.announcement,
        introducedBy: e.introducedBy, relay: e.relayAnn.relay })));
  }
  /** Rank discovered relays with the existing diversity-capped selection. */
  select(options = {}) {
    const { requireE2E = false, ...selectionOptions } = options;
    return selectRelays([...this.candidates({ requireE2E })], {
      selfNodeId: this.selfNodeId,
      allowPrivateAddresses: this.allowPrivateAddresses,
      now: this.now(), ...selectionOptions });
  }
}

// --- wire frames (opt-in: transport allowPeerDiscovery) -------------------
const send = (transport, socket, payload) => {
  if (!transport || typeof transport.send !== 'function') {
    throw new TypeError('transport must expose send(socket, payload)');
  }
  transport.send(socket, payload);
};
export function sendRelayAnnouncement(transport, socket, relayAnn) {
  send(transport, socket, { type: 'RELAY_DISCOVERY_ANNOUNCE', relayAnn });
}
export function sendRelayDiscoveryRequest(transport, socket, { want = 8 } = {}) {
  if (!Number.isSafeInteger(want) || want < 1 || want > MAX_RELAY_EXCHANGE) {
    throw new RangeError('Invalid want');
  }
  const requestId = randomBytes(16).toString('hex');
  send(transport, socket, { type: 'RELAY_DISCOVERY_REQUEST', requestId, want });
  return requestId;
}
/**
 * Handle one relay-discovery frame. `selfRelayAnn` (a serving node's own
 * announcement) is offered first in responses. Bad frames never throw;
 * solicited-response/identity checks stay with the caller, as in join().
 */
export function handleRelayDiscoveryFrame(book, payload,
    { introducedBy = null, selfRelayAnn = null } = {}) {
  const bad = reason => Object.freeze({ ok: false, reason, accepted: 0 });
  if (!book || typeof book.add !== 'function') throw new TypeError('book must be a RelayBook');
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return bad('invalid-frame');
  }
  if (payload.type === 'RELAY_DISCOVERY_ANNOUNCE' &&
      exact(payload, ['type', 'relayAnn'])) {
    const r = book.add(payload.relayAnn, { introducedBy, source: 'pex' });
    return Object.freeze({ ok: true, accepted: r.accepted ? 1 : 0, reason: r.reason });
  }
  if (payload.type === 'RELAY_DISCOVERY_REQUEST' &&
      exact(payload, ['type', 'requestId', 'want']) &&
      /^[a-f0-9]{32}$/.test(payload.requestId ?? '') &&
      Number.isSafeInteger(payload.want) && payload.want >= 1 &&
      payload.want <= MAX_RELAY_EXCHANGE) {
    const known = book.list(payload.want,
      { excludeNodeIds: introducedBy ? [introducedBy] : [] });
    const relayAnns = (selfRelayAnn &&
        verifyRelayAnnouncement(selfRelayAnn,
          { allowPrivateAddresses: book.allowPrivateAddresses }).ok
      ? [selfRelayAnn, ...known.filter(a => a.nodeId !== selfRelayAnn.nodeId)]
      : known).slice(0, payload.want);
    return Object.freeze({ ok: true, accepted: 0, response: Object.freeze({
      type: 'RELAY_DISCOVERY_RESPONSE', requestId: payload.requestId, relayAnns }) });
  }
  if (payload.type === 'RELAY_DISCOVERY_RESPONSE' &&
      exact(payload, ['type', 'requestId', 'relayAnns']) &&
      /^[a-f0-9]{32}$/.test(payload.requestId ?? '') &&
      Array.isArray(payload.relayAnns) &&
      payload.relayAnns.length <= MAX_RELAY_EXCHANGE) {
    let accepted = 0;
    for (const relayAnn of payload.relayAnns) {
      if (book.add(relayAnn, { introducedBy, source: 'pex' }).accepted) accepted++;
    }
    return Object.freeze({ ok: true, accepted, offered: payload.relayAnns.length });
  }
  return bad('invalid-frame');
}
