import { createHash, sign, verify, createPublicKey } from 'node:crypto';

const HASH = /^[a-f0-9]{64}$/;
const DEFAULT_MAX_EVENTS = 10_000;
const DEFAULT_MAX_TTL_MS = 10 * 60_000;
const ALLOWED_TYPES = new Set(['peer-seen', 'peer-expired', 'chunk-available', 'chunk-unavailable']);
const EVENT_FIELDS = new Set(['originId', 'type', 'createdAt', 'ttlMs', 'chunkId', 'peerId']);
const KNOWN_OPTIONS = ['maxEvents', 'maxTtlMs', 'now', 'authorizeOrigin', 'revokedNodeIds'];
const KNOWN_CREATE = ['identity', 'type', 'chunkId', 'peerId', 'ttlMs', 'hopsRemaining'];
function exactSubset(value, known, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Reflect.ownKeys(value).some(k => !known.includes(k))) {
    throw new TypeError(`Unknown ${label} option`);
  }
  return value;
}
// Strict v1 wire conformance (docs/PROTOCOL_IMMUTABILITY.md section 4:
// Ed25519 origin signature, unknown fields rejected; section 6 vectors):
// bounded origin PEM and canonical base64 signature, matching the peer
// envelope verifier bounds.
const MAX_KEY_PEM_CHARS = 512;
const MAX_SIGNATURE_CHARS = 128;
function decodeCanonicalSignature(value) {
  if (typeof value !== 'string' || value.length > MAX_SIGNATURE_CHARS) return null;
  const decoded = Buffer.from(value, 'base64');
  return decoded.length === 64 && decoded.toString('base64') === value ? decoded : null;
}

function canonical(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new TypeError('Gossip numbers must be safe integers');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (typeof value === 'object' && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  }
  throw new TypeError('Unsupported gossip value');
}

function stableBody(event) {
  const body = {};
  for (const key of Object.keys(event)) if (EVENT_FIELDS.has(key)) body[key] = event[key];
  return body;
}

function calculateEventId(body) {
  return createHash('sha256').update(canonical(body)).digest('hex');
}

function validateOriginSignature(event) {
  try {
    if (typeof event.originPublicKeyPem !== 'string' || event.originPublicKeyPem.length > MAX_KEY_PEM_CHARS) return false;
    const signature = decodeCanonicalSignature(event.originSignature);
    if (!signature) return false;
    const publicKey = createPublicKey(event.originPublicKeyPem);
    if (publicKey.asymmetricKeyType !== 'ed25519') return false;
    const derivedId = createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
    if (derivedId !== event.originId) return false;
    return verify(null, Buffer.from(canonical(stableBody(event))), publicKey, signature);
  } catch { return false; }
}

// Cheap structural checks only (shape, bounds, eventId hash): no PEM
// parse, no Ed25519 verify. accept() runs these plus expiry/duplicate/
// stale/capacity rejections before the signature check, so replayed,
// expired or stale floods never reach the expensive verification. Those
// pre-signature rejections mutate no state and mark nothing seen, so
// deciding them on unauthenticated fields cannot accept or poison
// anything; only a verified event is ever recorded.
function structuralEvent(event) {
  if (!event || typeof event !== 'object' || Array.isArray(event)) return false;
  if (typeof event.originId !== 'string' || !HASH.test(event.originId) ||
      typeof event.eventId !== 'string' || !HASH.test(event.eventId) ||
      !ALLOWED_TYPES.has(event.type) ||
      !Number.isSafeInteger(event.createdAt) || event.createdAt <= 0 ||
      !Number.isSafeInteger(event.ttlMs) || event.ttlMs <= 0 || event.ttlMs > DEFAULT_MAX_TTL_MS ||
      !Number.isSafeInteger(event.hopsRemaining) || event.hopsRemaining < 0 || event.hopsRemaining > 16 ||
      (event.chunkId !== undefined && (typeof event.chunkId !== 'string' || !HASH.test(event.chunkId))) ||
      (event.peerId !== undefined && (typeof event.peerId !== 'string' || !HASH.test(event.peerId)))) return false;
  const expectedKeys = new Set([...EVENT_FIELDS, 'eventId', 'hopsRemaining', 'originPublicKeyPem', 'originSignature']);
  if (Reflect.ownKeys(event).some(key => !expectedKeys.has(key))) return false;
  return calculateEventId(stableBody(event)) === event.eventId;
}

function validEvent(event) {
  return structuralEvent(event) && validateOriginSignature(event);
}

function transitionSubject(event) {
  if (event.type.startsWith('peer-')) {
    return { kind: 'peer', id: event.peerId ?? event.originId };
  }
  return event.chunkId ? { kind: 'chunk', id: event.chunkId } : null;
}

/**
 * Bounded gossip relay. The origin signs immutable event fields; forwarding nodes
 * may decrement hopsRemaining without being able to forge or alter the event.
 * Transitions are ordered per (origin, subject): a delayed older event
 * (peer-seen after a newer peer-expired, chunk-available after a newer
 * chunk-unavailable) is rejected as stale instead of resurrecting state.
 * Different origins may still disagree; same-timestamp conflicts from one
 * origin fail closed (first wins) rather than flip-flopping. Tombstones are
 * kept until createdAt+maxTtlMs so a longer-TTL older event cannot revive a
 * subject after the newer event itself expires. No wire-format change.
 * Gossip is still only a hint: consumers must independently verify peer liveness
 * and the referenced content.
 */
export class GossipRelay {
  constructor(options = {}) {
    exactSubset(options, KNOWN_OPTIONS, 'gossip relay');
    const { maxEvents = DEFAULT_MAX_EVENTS, maxTtlMs = DEFAULT_MAX_TTL_MS, now = () => Date.now(),
      authorizeOrigin = null, revokedNodeIds = null } = options;
    if (!Number.isSafeInteger(maxEvents) || maxEvents < 1 || maxEvents > 1_000_000) throw new RangeError('Invalid maxEvents');
    if (!Number.isSafeInteger(maxTtlMs) || maxTtlMs < 1 || maxTtlMs > DEFAULT_MAX_TTL_MS) throw new RangeError('Invalid maxTtlMs');
    if (typeof now !== 'function') throw new TypeError('now must be a function');
    if (authorizeOrigin !== null && typeof authorizeOrigin !== 'function') {
      throw new TypeError('authorizeOrigin must be a function');
    }
    this.authorizeOrigin = authorizeOrigin;
    // Optional revokedNodeIds seed/live Set (docs/discovery-relay-tombstone-seeds.md)
    if (revokedNodeIds !== null && (!(revokedNodeIds instanceof Set || Array.isArray(revokedNodeIds)) ||
        revokedNodeIds.size > 4096 || revokedNodeIds.length > 4096 ||
        [...revokedNodeIds].some(id => typeof id !== 'string' || !HASH.test(id)))) {
      throw new TypeError('revokedNodeIds must be an array/Set of at most 4096 node IDs');
    }
    this.revokedOrigins = revokedNodeIds instanceof Set ? revokedNodeIds
      : new Set(revokedNodeIds ?? []);
    this.maxEvents = maxEvents;
    this.maxTtlMs = maxTtlMs;
    this.now = now;
    this.seen = new Map();
    this.transitions = new Map(); // origin:kind:id -> latest transition
  }

  // Admission verdict (docs/gossip-relay-authorizer.md): synchronous
  // exact-true, fail-closed; a revokeOrigin tombstone wins over it.
  #admitted(originId) {
    if (this.revokedOrigins.has(originId)) return false;
    if (!this.authorizeOrigin) return true;
    try { return this.authorizeOrigin(originId) === true; } catch { return false; }
  }

  /** Tombstone an origin: later events refused, recorded transitions
   * purged immediately. Bounded by maxEvents like every other map. */
  revokeOrigin(originId) {
    if (typeof originId !== 'string' || !HASH.test(originId)) {
      throw new TypeError('originId must be a node id');
    }
    if (!this.revokedOrigins.has(originId) && this.revokedOrigins.size >= this.maxEvents) {
      throw new RangeError('Revoked-origin tombstone capacity reached');
    }
    this.revokedOrigins.add(originId);
    for (const [key, t] of this.transitions) {
      if (t.originId === originId) this.transitions.delete(key);
    }
  }

  create(args = {}) {
    exactSubset(args, KNOWN_CREATE, 'gossip create');
    const { identity, type, chunkId, peerId, ttlMs = 60_000, hopsRemaining = 8 } = args;
    if (!identity?.privateKey || typeof identity.publicKeyPem !== 'string' || typeof identity.nodeId !== 'string' || !HASH.test(identity.nodeId)) {
      throw new TypeError('A valid origin node identity is required');
    }
    if (!ALLOWED_TYPES.has(type)) throw new TypeError('Unsupported gossip event type');
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1 || !Number.isSafeInteger(hopsRemaining) || hopsRemaining < 0 || hopsRemaining > 16) throw new TypeError('Invalid gossip TTL or hop count');
    const body = { originId: identity.nodeId, type, createdAt: this.now(), ttlMs: Math.min(ttlMs, this.maxTtlMs) };
    if (chunkId !== undefined) body.chunkId = chunkId;
    if (peerId !== undefined) body.peerId = peerId;
    const bytes = Buffer.from(canonical(body));
    const eventId = calculateEventId(body);
    const event = Object.freeze({
      ...body,
      eventId,
      hopsRemaining,
      originPublicKeyPem: identity.publicKeyPem,
      originSignature: sign(null, bytes, identity.privateKey).toString('base64'),
    });
    if (!validEvent(event)) throw new TypeError('Invalid gossip event fields or identity');
    const result = this.accept(event);
    if (!result.accepted && result.reason === 'stale-transition') {
      throw new TypeError('Gossip event is stale against a newer transition');
    }
    return event;
  }

  accept(event) {
    const now = this.now();
    this.#prune(now);
    // Cheap-first: every rejection above the signature check is decided
    // without PEM parsing or Ed25519 verification and mutates nothing.
    if (!structuralEvent(event) || event.ttlMs > this.maxTtlMs) return { accepted: false, reason: 'invalid-event' };
    if (event.createdAt > now + 30_000 || now - event.createdAt > event.ttlMs) return { accepted: false, reason: 'expired-event' };
    // Admission before duplicate/stale/capacity/signature: deciding on
    // the claimed originId can only refuse, never accept or poison --
    // a spoofed admitted id still needs its signature below, and a
    // refused event marks nothing seen and consumes no slot. A peer-*
    // subject is gated too, so hints cannot resurrect a revoked peer.
    const subjectPeer = event.type.startsWith('peer-') ? (event.peerId ?? event.originId) : null;
    if (!this.#admitted(event.originId) ||
        (subjectPeer !== null && subjectPeer !== event.originId && !this.#admitted(subjectPeer))) {
      return { accepted: false, reason: 'not-admitted' };
    }
    if (this.seen.has(event.eventId)) return { accepted: false, reason: 'duplicate' };
    const subject = transitionSubject(event);
    const key = subject ? `${event.originId}:${subject.kind}:${subject.id}` : null;
    const previous = key ? this.transitions.get(key) : undefined;
    if (previous && event.createdAt <= previous.createdAt) {
      return { accepted: false, reason: 'stale-transition',
        currentType: previous.type, currentCreatedAt: previous.createdAt };
    }
    if (this.seen.size >= this.maxEvents ||
        (key && !previous && this.transitions.size >= this.maxEvents)) {
      return { accepted: false, reason: 'capacity' };
    }
    if (!validateOriginSignature(event)) return { accepted: false, reason: 'invalid-event' };
    this.seen.set(event.eventId, event.createdAt + event.ttlMs);
    let transition = null;
    if (key) {
      transition = Object.freeze({ originId: event.originId,
        subjectKind: subject.kind, subjectId: subject.id,
        previousType: previous?.type ?? null, type: event.type,
        createdAt: event.createdAt, expiresAt: event.createdAt + event.ttlMs,
        eventId: event.eventId });
      this.transitions.set(key, transition);
    }
    return { accepted: true, transition,
      forward: event.hopsRemaining > 0 ? Object.freeze({ ...event, hopsRemaining: event.hopsRemaining - 1 }) : null };
  }

  snapshot() {
    this.#prune(this.now());
    return Object.freeze([...this.seen.keys()]);
  }

  /** Latest unexpired transition per (origin, subject); expired ones are
   * omitted here but retained internally as anti-resurrection tombstones. */
  transitionSnapshot() {
    const now = this.now();
    this.#prune(now);
    return Object.freeze([...this.transitions.values()]
      .filter(t => t.expiresAt > now && this.#admitted(t.originId))
      .sort((a, b) => `${a.originId}:${a.subjectKind}:${a.subjectId}`
        .localeCompare(`${b.originId}:${b.subjectKind}:${b.subjectId}`)));
  }

  #prune(now) {
    for (const [id, expiresAt] of this.seen) if (expiresAt <= now) this.seen.delete(id);
    for (const [key, t] of this.transitions) {
      if (t.createdAt + this.maxTtlMs <= now) this.transitions.delete(key);
    }
  }
}
