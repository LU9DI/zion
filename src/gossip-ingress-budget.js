const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['eventsPerSecond', 'burstEvents',
  'perSenderEventsPerSecond', 'perSenderBurstEvents',
  'perOriginEventsPerSecond', 'perOriginBurstEvents', 'now'];
const MAX_TRACKED_KEYS = 4096;

/**
 * Ingress budget for gossip frames, charged BEFORE origin-signature
 * verification (no wire change). Verifying an event costs a PEM parse,
 * a DER export and an Ed25519 verify, so an authenticated peer flooding
 * novel forged events could otherwise burn unbounded CPU; the forward
 * scheduler only bounds outbound copies. Every frame that reaches the
 * mesh must be affordable by ALL token buckets: global (total verify
 * CPU), per-sender (transport-authenticated forwarder, so one flooding
 * peer cannot starve others) and per-claimed-origin (the originId is
 * still unauthenticated at this point, so this only bounds floods
 * claiming one origin; rotating claimed origins is still capped by the
 * per-sender and global buckets). Duplicates also pay: total frame work
 * stays bounded and defaults leave headroom over the forward budget.
 * Fail-closed: invalid config throws, a zero rate admits nothing (burst
 * included), unknown senders/origins share one bucket, and key-space
 * overflow shares one bucket instead of growing unbounded. A denied
 * frame is not marked seen anywhere, so a legitimate event retried
 * after refill (within its TTL) can still be accepted.
 */
export class GossipIngressBudget {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown gossip ingress budget option');
    }
    const rate = (name, value, fallback) => {
      const v = value ?? fallback;
      if (!Number.isSafeInteger(v) || v < 0 || v > 1_000_000) {
        throw new RangeError(`Invalid ${name}`);
      }
      return v;
    };
    this.eventsPerSecond = rate('eventsPerSecond',
      options.eventsPerSecond, 512);
    this.burstEvents = rate('burstEvents', options.burstEvents, 1024);
    this.perSenderRate = rate('perSenderEventsPerSecond',
      options.perSenderEventsPerSecond, 128);
    this.perSenderBurst = rate('perSenderBurstEvents',
      options.perSenderBurstEvents, 256);
    this.perOriginRate = rate('perOriginEventsPerSecond',
      options.perOriginEventsPerSecond, 64);
    this.perOriginBurst = rate('perOriginBurstEvents',
      options.perOriginBurstEvents, 128);
    if (options.now !== undefined && typeof options.now !== 'function') {
      throw new TypeError('now must be a function');
    }
    this.now = options.now ?? (() => Date.now());
    this.global = this.#bucket(this.eventsPerSecond, this.burstEvents);
    this.senders = new Map(); this.origins = new Map();
    this.stats = { admitted: 0, denied: 0 };
  }

  #bucket(ratePerSecond, burst) {
    // Zero rate fails closed: no initial burst either.
    const capacity = ratePerSecond === 0 ? 0 : burst;
    return { rate: ratePerSecond, burst: capacity, tokens: capacity,
      updatedAt: this.now() };
  }

  #keyed(map, key, ratePerSecond, burst) {
    let bucket = map.get(key);
    if (!bucket) {
      if (map.size >= MAX_TRACKED_KEYS) key = '__overflow__';
      bucket = map.get(key);
      if (!bucket) { bucket = this.#bucket(ratePerSecond, burst); map.set(key, bucket); }
    }
    return bucket;
  }

  #refill(bucket, now) {
    const elapsed = Math.max(0, now - bucket.updatedAt);
    bucket.tokens = Math.min(bucket.burst,
      bucket.tokens + bucket.rate * elapsed / 1000);
    bucket.updatedAt = now;
  }

  /**
   * Try to admit one inbound frame. Charges one token from every bucket
   * only if all can afford it. `senderId` is transport-authenticated;
   * `originId` is the still-unverified claim inside the event.
   */
  tryAcquire({ senderId = null, originId = null } = {}) {
    const now = this.now();
    const sender = this.#keyed(this.senders,
      HASH.test(senderId ?? '') ? senderId : '__unknown__',
      this.perSenderRate, this.perSenderBurst);
    const origin = this.#keyed(this.origins,
      HASH.test(originId ?? '') ? originId : '__unknown__',
      this.perOriginRate, this.perOriginBurst);
    const buckets = [this.global, sender, origin];
    for (const bucket of buckets) this.#refill(bucket, now);
    if (buckets.some(b => b.tokens < 1)) {
      this.stats.denied++;
      return false;
    }
    for (const bucket of buckets) bucket.tokens -= 1;
    this.stats.admitted++;
    return true;
  }

  snapshot() {
    return Object.freeze({ ...this.stats,
      trackedSenders: this.senders.size,
      trackedOrigins: this.origins.size });
  }
}
