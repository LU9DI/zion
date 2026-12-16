const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['bytesPerSecond', 'burstBytes', 'perOriginBytesPerSecond',
  'perSenderBytesPerSecond', 'perPeerBytesPerSecond', 'maxQueuedJobs',
  'maxQueuedPerOrigin', 'maxQueueMs', 'now', 'authorizePeer', 'revokedNodeIds'];
const MAX_TRACKED_KEYS = 4096;

/**
 * Bandwidth scheduler for gossip forwards (no wire change). Every forwarded
 * copy (~600 B) must be affordable by ALL token buckets: global, per-origin,
 * per-sender (transport-authenticated forwarder) and per-destination peer.
 * Unaffordable copies wait in a bounded queue (per-origin cap, deadline =
 * min(event expiry, now+maxQueueMs)); a flooding origin therefore cannot
 * consume another origin's share or amplify 1 inbound frame beyond
 * fanout copies within the global budget. Fail-closed: invalid config
 * throws, a zero rate forwards nothing, unknown senders share one bucket,
 * and key-space overflow shares one bucket instead of growing unbounded.
 * Charges apply only on successful delivery.
 */
export class GossipForwardScheduler {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown gossip forward scheduler option');
    }
    const rate = (name, value, fallback) => {
      const v = value ?? fallback;
      if (!Number.isSafeInteger(v) || v < 0 || v > 1_000_000_000) {
        throw new RangeError(`Invalid ${name}`);
      }
      return v;
    };
    this.bytesPerSecond = rate('bytesPerSecond', options.bytesPerSecond, 32_768);
    this.burstBytes = rate('burstBytes', options.burstBytes, 65_536);
    this.perOriginRate = rate('perOriginBytesPerSecond',
      options.perOriginBytesPerSecond, 8_192);
    this.perSenderRate = rate('perSenderBytesPerSecond',
      options.perSenderBytesPerSecond, 8_192);
    this.perPeerRate = rate('perPeerBytesPerSecond',
      options.perPeerBytesPerSecond, 16_384);
    const cap = (name, value, fallback, max) => {
      const v = value ?? fallback;
      if (!Number.isSafeInteger(v) || v < 1 || v > max) {
        throw new RangeError(`Invalid ${name}`);
      }
      return v;
    };
    this.maxQueuedJobs = cap('maxQueuedJobs', options.maxQueuedJobs, 256, 100_000);
    this.maxQueuedPerOrigin = cap('maxQueuedPerOrigin',
      options.maxQueuedPerOrigin, 32, 100_000);
    this.maxQueueMs = cap('maxQueueMs', options.maxQueueMs, 30_000, 3_600_000);
    if (options.now !== undefined && typeof options.now !== 'function') {
      throw new TypeError('now must be a function');
    }
    if (options.authorizePeer !== undefined &&
        options.authorizePeer !== null &&
        typeof options.authorizePeer !== 'function') {
      throw new TypeError('authorizePeer must be a function');
    }
    this.authorizePeer = options.authorizePeer ?? null;
    // Optional revokedNodeIds seed/live Set (docs/ingress-tombstone-seeds.md):
    // tombstones win over authorizePeer; absent = previous behavior.
    const seed = options.revokedNodeIds ?? null;
    if (seed !== null && (!(seed instanceof Set || Array.isArray(seed)) ||
        seed.size > MAX_TRACKED_KEYS || seed.length > MAX_TRACKED_KEYS ||
        [...seed].some(id => typeof id !== 'string' || !HASH.test(id)))) {
      throw new TypeError('revokedNodeIds must be an array/Set of at most 4096 SHA-256 node IDs');
    }
    this.revokedPeers = seed instanceof Set ? seed : new Set(seed ?? []);
    this.now = options.now ?? (() => Date.now());
    // Burst scales with each bucket's rate share of the global burst.
    const burstFor = r => this.bytesPerSecond === 0 ? 0
      : Math.max(0, Math.floor(this.burstBytes * r / this.bytesPerSecond));
    this.global = this.#bucket(this.bytesPerSecond, this.burstBytes);
    this.origins = new Map(); this.senders = new Map(); this.peers = new Map();
    this.originBurst = burstFor(this.perOriginRate);
    this.senderBurst = burstFor(this.perSenderRate);
    this.peerBurst = burstFor(this.perPeerRate);
    this.queue = []; // {event, originId, senderId, destinations:Set, bytes, deadline}
    this.stats = { sentCopies: 0, sentBytes: 0, queuedJobs: 0,
      droppedQueueFull: 0, droppedExpired: 0, droppedNoPeer: 0,
      droppedNotAdmitted: 0 };
  }

  #bucket(ratePerSecond, burst) {
    return { rate: ratePerSecond, burst, tokens: burst, updatedAt: this.now() };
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

  // Admission verdict (docs/gossip-forward-scheduler-authorizer.md):
  // synchronous exact-true, fail-closed; a revokePeer tombstone wins.
  #admitted(nodeId) {
    if (this.revokedPeers.has(nodeId)) return false;
    if (!this.authorizePeer) return true;
    try { return this.authorizePeer(nodeId) === true; } catch { return false; }
  }

  /** Tombstone a peer: later jobs from/to it refused, queued copies
   * purged immediately. Bounded like every other tracked key space. */
  revokePeer(nodeId) {
    if (typeof nodeId !== 'string' || !HASH.test(nodeId)) {
      throw new TypeError('nodeId must be a node id');
    }
    if (!this.revokedPeers.has(nodeId) &&
        this.revokedPeers.size >= MAX_TRACKED_KEYS) {
      throw new RangeError('Revoked-peer tombstone capacity reached');
    }
    this.revokedPeers.add(nodeId);
    for (const job of [...this.queue]) {
      if (job.originId === nodeId || job.senderId === nodeId) {
        this.stats.droppedNotAdmitted += job.destinations.size;
        this.queue.splice(this.queue.indexOf(job), 1);
      } else if (job.destinations.delete(nodeId)) {
        this.stats.droppedNotAdmitted++;
        if (job.destinations.size === 0) {
          this.queue.splice(this.queue.indexOf(job), 1);
        }
      }
    }
  }

  /**
   * Queue one forward job and drain immediately. `deliver(nodeId, event)`
   * must return true only if the copy was handed to the transport.
   * Returns copies sent now.
   */
  enqueue({ event, senderId = null, destinations, bytes, deliver }) {
    if (!event || !HASH.test(event.originId ?? '') ||
        !Number.isSafeInteger(bytes) || bytes < 1 ||
        !Array.isArray(destinations) || typeof deliver !== 'function') {
      throw new TypeError('Invalid forward job');
    }
    const sender = HASH.test(senderId ?? '') ? senderId : '__unknown__';
    if (!this.#admitted(event.originId) ||
        (sender !== '__unknown__' && !this.#admitted(sender))) {
      this.stats.droppedNotAdmitted += new Set(destinations).size;
      return 0;
    }
    const admittedDestinations = [...new Set(destinations)]
      .filter(nodeId => this.#admitted(nodeId));
    if (admittedDestinations.length === 0) {
      this.stats.droppedNotAdmitted += new Set(destinations).size;
      return 0;
    }
    this.stats.droppedNotAdmitted +=
      new Set(destinations).size - admittedDestinations.length;
    const now = this.now();
    const queuedForOrigin = this.queue
      .reduce((n, j) => n + (j.originId === event.originId ? 1 : 0), 0);
    if (this.queue.length >= this.maxQueuedJobs ||
        queuedForOrigin >= this.maxQueuedPerOrigin) {
      this.stats.droppedQueueFull++;
      return 0;
    }
    const eventExpiry = Number.isFinite(event.createdAt + event.ttlMs)
      ? event.createdAt + event.ttlMs : now + this.maxQueueMs;
    this.queue.push({ event, originId: event.originId,
      senderId: sender,
      destinations: new Set(admittedDestinations), bytes, deliver,
      deadline: Math.min(eventExpiry, now + this.maxQueueMs) });
    this.stats.queuedJobs++;
    return this.drain();
  }

  /** Send every currently affordable queued copy. Returns copies sent. */
  drain() {
    const now = this.now();
    let sent = 0;
    this.#refill(this.global, now);
    for (const job of [...this.queue]) {
      if (now >= job.deadline) {
        this.stats.droppedExpired += job.destinations.size;
        this.queue.splice(this.queue.indexOf(job), 1);
        continue;
      }
      if (!this.#admitted(job.originId) ||
          (job.senderId !== '__unknown__' && !this.#admitted(job.senderId))) {
        this.stats.droppedNotAdmitted += job.destinations.size;
        this.queue.splice(this.queue.indexOf(job), 1);
        continue;
      }
      const origin = this.#keyed(this.origins, job.originId,
        this.perOriginRate, this.originBurst);
      const sender = this.#keyed(this.senders, job.senderId,
        this.perSenderRate, this.senderBurst);
      this.#refill(origin, now); this.#refill(sender, now);
      for (const nodeId of [...job.destinations]) {
        if (!this.#admitted(nodeId)) {
          job.destinations.delete(nodeId);
          this.stats.droppedNotAdmitted++;
          continue;
        }
        const peer = this.#keyed(this.peers, nodeId,
          this.perPeerRate, this.peerBurst);
        this.#refill(peer, now);
        const buckets = [this.global, origin, sender, peer];
        if (buckets.some(b => b.tokens < job.bytes)) continue; // stays queued
        let delivered;
        try { delivered = job.deliver(nodeId, job.event); }
        catch { delivered = false; }
        job.destinations.delete(nodeId);
        if (!delivered) { this.stats.droppedNoPeer++; continue; }
        for (const b of buckets) b.tokens -= job.bytes;
        this.stats.sentCopies++; this.stats.sentBytes += job.bytes; sent++;
      }
      if (job.destinations.size === 0) {
        this.queue.splice(this.queue.indexOf(job), 1);
      }
    }
    return sent;
  }

  get pendingJobs() { return this.queue.length; }

  snapshot() {
    return Object.freeze({ pendingJobs: this.queue.length,
      pendingCopies: this.queue.reduce((n, j) => n + j.destinations.size, 0),
      ...this.stats });
  }
}
