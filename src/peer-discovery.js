// Signed peer discovery: bootstrap + peer exchange (docs/PEER_DISCOVERY.md).
// Each peer signs its own announcement; relays are untrusted. The peer
// book bounds Sybil/eclipse influence (per-subnet, per-introducer, total
// caps) and refuses private/reserved endpoints unless the operator opts in.
import { createHash, createPublicKey, randomBytes, randomInt, sign, verify } from 'node:crypto';
import { isIP } from 'node:net';

const FIELDS = ['schemaVersion', 'protocol', 'nodeId', 'publicKeyPem', 'host',
  'port', 'issuedAt', 'expiresAt', 'nonce', 'signature'];
const MAX_TTL_MS = 3_600_000;
const MAX_SKEW_MS = 300_000;
export const MAX_EXCHANGE_ANNOUNCEMENTS = 32;
const canonical = v => Array.isArray(v) ? `[${v.map(canonical).join(',')}]`
  : v && typeof v === 'object'
    ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`
    : JSON.stringify(v);
const exact = (o, keys) => !!o && typeof o === 'object' && !Array.isArray(o) &&
  Reflect.ownKeys(o).length === keys.length && keys.every(k => Object.hasOwn(o, k));

// --- address policy -------------------------------------------------------
const v4 = host => host.split('.').map(Number);
function isPrivateV4([a, b, c]) {
  return a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 192 && b === 88 && c === 99) || // 6to4 relay, deprecated
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113);
}
function expandV6(host) {
  let h = host.toLowerCase();
  const mapped = h.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return { mappedV4: mapped[1] };
  const [left, right] = h.split('::');
  const l = left ? left.split(':') : []; const r = right ? right.split(':') : [];
  if (h.includes('::')) return { groups: [...l, ...Array(8 - l.length - r.length).fill('0'), ...r] };
  return { groups: h.split(':') };
}
export function classifyHost(host) {
  const kind = typeof host === 'string' ? isIP(host) : 0;
  if (!kind) return null; // hostnames refused: rebinding/SSRF vector
  if (kind === 4) {
    const o = v4(host);
    return { family: 4, subnet: `v4:${o[0]}.${o[1]}.${o[2]}.0/24`, private: isPrivateV4(o) };
  }
  const { groups, mappedV4 } = expandV6(host);
  if (mappedV4) { const c = classifyHost(mappedV4); return { ...c, family: 6 }; }
  const g = groups.map(x => parseInt(x || '0', 16));
  // IPv4-mapped in hex form (::ffff:7f00:1): classify by the embedded
  // IPv4, exactly like the dotted form above, or loopback/private
  // endpoints slip past the public-address policy in hex clothing.
  if (g.slice(0, 5).every(x => x === 0) && g[5] === 0xffff) {
    const mapped = classifyHost(
      `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`);
    return { ...mapped, family: 6 };
  }
  const priv = g.every(x => x === 0) || // ::
    (g.slice(0, 7).every(x => x === 0) && g[7] === 1) || // ::1
    (g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xfe00) === 0xfc00 ||
    (g[0] & 0xff00) === 0xff00 || (g[0] === 0x2001 && g[1] === 0x0db8) ||
    // IANA special-purpose, non-global: discard-only 100::/64,
    // NAT64 64:ff9b::/96 + 64:ff9b:1::/48, SRv6 SIDs 5f00::/16,
    // Teredo 2001::/32, benchmarking 2001:2::/48, ORCHID 2001:10::/28
    // and ORCHIDv2 2001:20::/28. None is a dialable public endpoint.
    (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) ||
    (g[0] === 0x0064 && g[1] === 0xff9b) || g[0] === 0x5f00 ||
    (g[0] === 0x2001 && (g[1] === 0 || g[1] === 2 ||
      (g[1] & 0xfff0) === 0x0010 || (g[1] & 0xfff0) === 0x0020));
  return { family: 6, subnet: `v6:${g.slice(0, 4).join(':')}::/64`, private: priv };
}

// --- announcements --------------------------------------------------------
export function createPeerAnnouncement({ identity, host, port,
  issuedAt = Date.now(), ttlMs = 900_000,
  nonce = randomBytes(16).toString('hex') } = {}) {
  if (!identity?.privateKey || !/^[a-f0-9]{64}$/.test(identity.nodeId ?? '') ||
      typeof identity.publicKeyPem !== 'string') throw new TypeError('Invalid node identity');
  if (!classifyHost(host)) throw new TypeError('host must be an IP literal');
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) throw new RangeError('Invalid port');
  if (!Number.isSafeInteger(issuedAt) || issuedAt < 0 ||
      !Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > MAX_TTL_MS) throw new RangeError('Invalid announcement lifetime');
  if (!/^[a-f0-9]{32,128}$/.test(nonce)) throw new TypeError('Invalid nonce');
  const payload = { schemaVersion: 1, protocol: 'zion-peer-announcement-v1',
    nodeId: identity.nodeId, publicKeyPem: identity.publicKeyPem, host, port,
    issuedAt, expiresAt: issuedAt + ttlMs, nonce };
  return Object.freeze({ ...payload,
    signature: sign(null, Buffer.from(canonical(payload)), identity.privateKey).toString('base64') });
}

/** Pure verification: shape, identity binding, signature, time, address policy. */
export function verifyPeerAnnouncement(ann, { now = Date.now(), allowPrivateAddresses = false } = {}) {
  const fail = reason => Object.freeze({ ok: false, reason });
  if (!exact(ann, FIELDS) || ann.schemaVersion !== 1 ||
      ann.protocol !== 'zion-peer-announcement-v1' ||
      !/^[a-f0-9]{64}$/.test(ann.nodeId ?? '') ||
      typeof ann.publicKeyPem !== 'string' || ann.publicKeyPem.length > 512 ||
      !Number.isSafeInteger(ann.port) || ann.port < 1 || ann.port > 65535 ||
      !/^[a-f0-9]{32,128}$/.test(ann.nonce ?? '')) return fail('invalid-announcement');
  const addr = classifyHost(ann.host);
  if (!addr) return fail('host-not-ip-literal');
  if (addr.private && !allowPrivateAddresses) return fail('private-address');
  if (!Number.isSafeInteger(now) || !Number.isSafeInteger(ann.issuedAt) ||
      !Number.isSafeInteger(ann.expiresAt) || ann.issuedAt > now + MAX_SKEW_MS ||
      ann.expiresAt <= now || ann.expiresAt <= ann.issuedAt ||
      ann.expiresAt - ann.issuedAt > MAX_TTL_MS) return fail('expired-or-time-invalid');
  let publicKey;
  try { publicKey = createPublicKey(ann.publicKeyPem); } catch { return fail('invalid-key'); }
  if (publicKey.asymmetricKeyType !== 'ed25519') return fail('invalid-key');
  const derived = createHash('sha256')
    .update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
  if (derived !== ann.nodeId) return fail('identity-mismatch');
  const sig = typeof ann.signature === 'string' && ann.signature.length <= 128
    ? Buffer.from(ann.signature, 'base64') : null;
  if (!sig || sig.length !== 64 || sig.toString('base64') !== ann.signature) return fail('invalid-signature');
  const { signature: _s, ...payload } = ann;
  let ok = false;
  try { ok = verify(null, Buffer.from(canonical(payload)), publicKey, sig); } catch { ok = false; }
  return ok ? Object.freeze({ ok: true, subnet: addr.subnet }) : fail('invalid-signature');
}

// --- peer book ------------------------------------------------------------
export class PeerBook {
  #peers = new Map(); // nodeId -> {announcement, subnet, introducedBy, source}
  #revoked = new Set(); // operator tombstones (revokePeer), operator-bounded
  #stats = { accepted: 0, rejected: {} };
  constructor(options = {}) {
    const known = ['maxPeers', 'maxPerSubnet', 'maxPerIntroducer',
      'allowPrivateAddresses', 'selfNodeId', 'now', 'authorizePeer', 'revokedNodeIds'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !known.includes(k))) throw new TypeError('Unknown peer book option');
    const { maxPeers = 256, maxPerSubnet = 4, maxPerIntroducer = 32,
      allowPrivateAddresses = false, selfNodeId = null, now = () => Date.now(),
      authorizePeer = null, revokedNodeIds = null } = options;
    for (const [v, name] of [[maxPeers, 'maxPeers'], [maxPerSubnet, 'maxPerSubnet'], [maxPerIntroducer, 'maxPerIntroducer']]) {
      if (!Number.isSafeInteger(v) || v < 1 || v > 100_000) throw new RangeError(`Invalid ${name}`);
    }
    if (typeof allowPrivateAddresses !== 'boolean' || typeof now !== 'function' ||
        (authorizePeer !== null && typeof authorizePeer !== 'function') ||
        (selfNodeId !== null && !/^[a-f0-9]{64}$/.test(selfNodeId))) throw new TypeError('Invalid peer book option');
    // Optional authorizePeer(nodeId): synchronous voucher-admission gate
    // (e.g. id => controller.isAdmitted(id)); exact true admits, anything
    // else (false/non-true/Promise/throw) refuses 'not-admitted' before
    // slot/cap accounting, and a peer that stops being admitted is purged
    // on next use, so revocation never waits for announcement expiry.
    // Absent = previous behavior. See docs/discovery-admission-authorizer.md.
    // Optional revokedNodeIds seed/live Set (docs/ingress-tombstone-seeds.md).
    if (revokedNodeIds !== null && (!(revokedNodeIds instanceof Set || Array.isArray(revokedNodeIds)) ||
        revokedNodeIds.size > 4096 || revokedNodeIds.length > 4096 ||
        [...revokedNodeIds].some(id => !/^[a-f0-9]{64}$/.test(id ?? '')))) {
      throw new TypeError('revokedNodeIds must be an array/Set of at most 4096 SHA-256 node IDs');
    }
    this.#revoked = revokedNodeIds instanceof Set ? revokedNodeIds
      : new Set(revokedNodeIds ?? []);
    Object.assign(this, { maxPeers, maxPerSubnet, maxPerIntroducer, allowPrivateAddresses, selfNodeId, now, authorizePeer });
  }
  get size() { this.#prune(); return this.#peers.size; }
  get stats() { return Object.freeze({ accepted: this.#stats.accepted,
    rejected: Object.freeze({ ...this.#stats.rejected }) }); }
  #admitted(nodeId) {
    if (this.#revoked.has(nodeId)) return false; // tombstone wins
    if (!this.authorizePeer) return true;
    try { return this.authorizePeer(nodeId) === true; } catch { return false; }
  }
  #prune() {
    const now = this.now();
    for (const [id, e] of this.#peers) {
      if (e.announcement.expiresAt <= now || this.#revoked.has(id) ||
          !this.#admitted(id)) this.#peers.delete(id);
    }
  }
  /** Operator tombstone check (revokePeer), authorizer-independent. */
  isRevoked(nodeId) { return this.#revoked.has(nodeId); }
  /**
   * Full admission verdict for a peer identity: tombstone wins, then
   * the optional authorizePeer (exact true, fail-closed). No authorizer
   * and no tombstone = admitted (previous behavior). Used for inbound
   * frames and outbound dials alike (docs/peer-inbound-authorizer.md).
   */
  admits(nodeId) {
    return /^[a-f0-9]{64}$/.test(nodeId ?? '') &&
      !this.#revoked.has(nodeId) && this.#admitted(nodeId);
  }
  /** Purge a peer now and refuse its future announcements ('revoked'). */
  revokePeer(nodeId) {
    if (!/^[a-f0-9]{64}$/.test(nodeId ?? '')) throw new TypeError('Invalid nodeId');
    this.#revoked.add(nodeId);
    return this.#peers.delete(nodeId);
  }
  #reject(reason) {
    this.#stats.rejected[reason] = (this.#stats.rejected[reason] ?? 0) + 1;
    return Object.freeze({ accepted: false, reason });
  }
  /**
   * source: 'bootstrap'|'direct' (operator-chosen, cap-exempt) or 'pex'
   * (learned from introducedBy, capped per subnet and per introducer).
   */
  add(announcement, { introducedBy = null, source = 'pex' } = {}) {
    if (!['bootstrap', 'direct', 'pex'].includes(source)) throw new TypeError('Invalid source');
    if (source === 'pex' && !/^[a-f0-9]{64}$/.test(introducedBy ?? '')) return this.#reject('missing-introducer');
    const v = verifyPeerAnnouncement(announcement,
      { now: this.now(), allowPrivateAddresses: this.allowPrivateAddresses });
    if (!v.ok) return this.#reject(v.reason);
    if (announcement.nodeId === this.selfNodeId) return this.#reject('self');
    if (this.#revoked.has(announcement.nodeId)) return this.#reject('revoked');
    if (!this.#admitted(announcement.nodeId)) {
      this.#peers.delete(announcement.nodeId); // revocation drops the live entry
      return this.#reject('not-admitted');
    }
    this.#prune();
    const existing = this.#peers.get(announcement.nodeId);
    if (existing) {
      const cur = existing.announcement;
      if (announcement.issuedAt < cur.issuedAt) return this.#reject('stale-rollback');
      if (announcement.issuedAt === cur.issuedAt) {
        return announcement.host === cur.host && announcement.port === cur.port
          ? Object.freeze({ accepted: true, reason: 'duplicate' })
          : this.#reject('conflicting-announcement');
      }
    } else if (this.#peers.size >= this.maxPeers) {
      return this.#reject('book-full'); // never evict known peers for newcomers
    }
    if (source === 'pex') {
      let inSubnet = 0; let fromIntroducer = 0;
      for (const e of this.#peers.values()) {
        if (e.announcement.nodeId === announcement.nodeId) continue;
        if (e.subnet === v.subnet) inSubnet++;
        if (e.introducedBy === introducedBy) fromIntroducer++;
      }
      if (inSubnet >= this.maxPerSubnet) return this.#reject('subnet-cap');
      if (fromIntroducer >= this.maxPerIntroducer) return this.#reject('introducer-cap');
    }
    this.#peers.set(announcement.nodeId, { announcement: Object.freeze({ ...announcement }),
      subnet: v.subnet, introducedBy: source === 'pex' ? introducedBy : null, source });
    this.#stats.accepted++;
    return Object.freeze({ accepted: true, reason: existing ? 'updated' : 'added' });
  }
  get(nodeId) { this.#prune(); return this.#peers.get(nodeId)?.announcement ?? null; }
  /** Diverse dial list: shuffle, then round-robin across subnets. */
  select(count = 8, { excludeNodeIds = [] } = {}) {
    this.#prune();
    if (!Number.isSafeInteger(count) || count < 0) throw new RangeError('Invalid count');
    const exclude = new Set(excludeNodeIds);
    const bySubnet = new Map();
    for (const e of this.#peers.values()) {
      if (exclude.has(e.announcement.nodeId)) continue;
      if (!bySubnet.has(e.subnet)) bySubnet.set(e.subnet, []);
      bySubnet.get(e.subnet).push(e.announcement);
    }
    const shuffle = a => { for (let i = a.length - 1; i > 0; i--) { const j = randomInt(i + 1); [a[i], a[j]] = [a[j], a[i]]; } return a; };
    const groups = shuffle([...bySubnet.values()].map(shuffle));
    const out = [];
    while (out.length < count && groups.some(g => g.length)) {
      for (const g of groups) { if (g.length && out.length < count) out.push(g.pop()); }
    }
    return out;
  }
}

// --- wire frames (opt-in: PeerTransport allowPeerDiscovery) ---------------
const send = (transport, socket, payload) => {
  if (!transport || typeof transport.send !== 'function') throw new TypeError('transport must expose send(socket, payload)');
  transport.send(socket, payload);
};
export function sendPeerAnnouncement(transport, socket, announcement) {
  send(transport, socket, { type: 'PEER_ANNOUNCE', announcement });
}
export function sendPeerExchangeRequest(transport, socket, { want = 16 } = {}) {
  if (!Number.isSafeInteger(want) || want < 1 || want > MAX_EXCHANGE_ANNOUNCEMENTS) throw new RangeError('Invalid want');
  const requestId = randomBytes(16).toString('hex');
  send(transport, socket, { type: 'PEER_EXCHANGE_REQUEST', requestId, want });
  return requestId;
}
/**
 * Handle one discovery frame. Returns a result; for a request it carries
 * `response` (payload to send back), for announce/response it reports how
 * many announcements the book accepted. Bad frames never throw.
 */
export function handlePeerDiscoveryFrame(book, payload, { introducedBy = null } = {}) {
  const bad = reason => Object.freeze({ ok: false, reason, accepted: 0 });
  if (!book || typeof book.add !== 'function') throw new TypeError('book must be a PeerBook');
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return bad('invalid-frame');
  if (payload.type === 'PEER_ANNOUNCE' && exact(payload, ['type', 'announcement'])) {
    const r = book.add(payload.announcement, { introducedBy, source: 'pex' });
    return Object.freeze({ ok: true, accepted: r.accepted ? 1 : 0, reason: r.reason });
  }
  if (payload.type === 'PEER_EXCHANGE_REQUEST' &&
      exact(payload, ['type', 'requestId', 'want']) &&
      /^[a-f0-9]{32}$/.test(payload.requestId ?? '') &&
      Number.isSafeInteger(payload.want) && payload.want >= 1 &&
      payload.want <= MAX_EXCHANGE_ANNOUNCEMENTS) {
    const announcements = book.select(payload.want,
      { excludeNodeIds: introducedBy ? [introducedBy] : [] });
    return Object.freeze({ ok: true, accepted: 0, response: Object.freeze({
      type: 'PEER_EXCHANGE_RESPONSE', requestId: payload.requestId, announcements }) });
  }
  if (payload.type === 'PEER_EXCHANGE_RESPONSE' &&
      exact(payload, ['type', 'requestId', 'announcements']) &&
      /^[a-f0-9]{32}$/.test(payload.requestId ?? '') &&
      Array.isArray(payload.announcements) &&
      payload.announcements.length <= MAX_EXCHANGE_ANNOUNCEMENTS) {
    let accepted = 0;
    for (const ann of payload.announcements) {
      if (book.add(ann, { introducedBy, source: 'pex' }).accepted) accepted++;
    }
    return Object.freeze({ ok: true, accepted, offered: payload.announcements.length });
  }
  return bad('invalid-frame');
}
