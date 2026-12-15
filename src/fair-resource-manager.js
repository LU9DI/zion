// Fair Resource & Abuse Prevention (experimental, opt-in;
// docs/FAIR_RESOURCE_MANAGER.md). Composes FairSharePolicy (quota from
// verified contribution), ContentSafetyLayer (screening) and
// storage-challenge (proof-of-possession); it does not replace
// PeerAbuseGuard/AdaptiveStorageCapacity/AdaptiveBandwidthPolicy at
// nodes. In-memory, deterministic with an injectable clock; identity
// uniqueness is not proven — Sybil resistance here is economic
// (pool-capped newcomer base, quota growth only from verified
// replicas of other users' content).
import { createHash } from 'node:crypto';
import { FairSharePolicy } from './fair-share-policy.js';
import { ContentSafetyLayer } from './content-safety.js';
import { answerStorageChallenge, createStorageChallenge,
  createStorageCommitment, verifyStorageChallengeResponse }
  from './storage-challenge.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const sha256 = data => createHash('sha256').update(data).digest('hex');
const exactSubset = (options, allowed, label) => {
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !allowed.includes(k))) {
    throw new TypeError(`Unknown ${label} option`);
  }
  return options;
};
const nonNegInt = (v, label) => {
  if (!Number.isSafeInteger(v) || v < 0) throw new TypeError(`${label} must be a non-negative safe integer`);
  return v;
};

// ---------- FairShare Engine: pure, order-independent allocation ----------
export function allocateFairShare(users, capacityBytes, options = {}) {
  exactSubset(options, ['baseQuotaBytes', 'newcomerBasePoolFraction',
    'maxShareWhenContended'], 'fair share allocation');
  const { baseQuotaBytes = 0, newcomerBasePoolFraction = 0.1,
    maxShareWhenContended = 0.5 } = options;
  nonNegInt(capacityBytes, 'capacityBytes');
  nonNegInt(baseQuotaBytes, 'baseQuotaBytes');
  if (!Array.isArray(users)) throw new TypeError('users must be an array');
  for (const [label, v] of [['newcomerBasePoolFraction', newcomerBasePoolFraction],
      ['maxShareWhenContended', maxShareWhenContended]]) {
    if (!Number.isFinite(v) || v < 0 || v > 1) throw new RangeError(`${label} must be 0..1`);
  }
  const seen = new Set();
  const rows = users.map(u => {
    if (!u || typeof u.userId !== 'string' || !u.userId || seen.has(u.userId)) {
      throw new TypeError('each user needs a unique userId');
    }
    seen.add(u.userId);
    nonNegInt(u.demandBytes, 'demandBytes');
    const contributedBytes = nonNegInt(u.contributedBytes ?? 0, 'contributedBytes');
    const reliability = u.reliability ?? 0.5;
    if (!Number.isFinite(reliability) || reliability < 0 || reliability > 1) {
      throw new RangeError('reliability must be 0..1');
    }
    const bandwidthKiBps = u.bandwidthKiBps ?? 0;
    if (!Number.isFinite(bandwidthKiBps) || bandwidthKiBps < 0) {
      throw new RangeError('bandwidthKiBps must be non-negative');
    }
    const reputationScore = u.reputationScore ?? 0;
    if (!Number.isFinite(reputationScore)) throw new RangeError('reputationScore must be finite');
    const contributionRatio = Math.min(1, contributedBytes / Math.max(1, u.demandBytes));
    const weight = (0.5 + reliability) * (1 + 2 * contributionRatio) *
      (1 + Math.min(bandwidthKiBps, 10240) / 10240 * 0.5) *
      Math.min(1.5, Math.max(0.5, 1 + reputationScore / 100));
    return { userId: u.userId, demandBytes: u.demandBytes, contributedBytes,
      reliability, newcomer: u.newcomer === true, weight, allocationBytes: 0,
      baseBytes: 0, capBytes: 0 };
  }).sort((a, b) => a.userId.localeCompare(b.userId));
  const contended = rows.filter(r => r.demandBytes > 0).length > 1;
  for (const r of rows) {
    r.capBytes = Math.min(r.demandBytes, contended
      ? Math.floor(capacityBytes * maxShareWhenContended) : capacityBytes,
      r.newcomer ? baseQuotaBytes : capacityBytes);
  }
  // Base quota first. Newcomers share a capped pool: N Sybil identities
  // split the pool instead of multiplying it.
  const poolBytes = Math.floor(capacityBytes * newcomerBasePoolFraction);
  const newcomers = rows.filter(r => r.newcomer);
  const newcomerBaseDemand = newcomers.reduce(
    (sum, r) => sum + Math.min(r.capBytes, baseQuotaBytes), 0);
  for (const r of rows) {
    r.baseBytes = r.newcomer
      ? (newcomerBaseDemand > 0
        ? Math.floor(Math.min(r.capBytes, baseQuotaBytes) *
            Math.min(1, poolBytes / newcomerBaseDemand))
        : 0)
      : Math.min(r.capBytes, baseQuotaBytes);
    r.allocationBytes = r.baseBytes;
  }
  let remaining = capacityBytes - rows.reduce((s, r) => s + r.allocationBytes, 0);
  if (remaining < 0) { // base alone exceeds capacity: scale base down fairly
    const totalBase = rows.reduce((s, r) => s + r.baseBytes, 0);
    for (const r of rows) {
      r.allocationBytes = r.baseBytes = Math.floor(r.baseBytes * capacityBytes / totalBase);
    }
    remaining = capacityBytes - rows.reduce((s, r) => s + r.allocationBytes, 0);
  }
  const fill = (candidates, amount) => {
    let left = amount;
    let active = candidates.filter(r => r.allocationBytes < r.capBytes);
    while (left > 0 && active.length > 0) {
      const totalWeight = active.reduce((sum, r) => sum + r.weight, 0);
      let granted = 0;
      for (const r of active) {
        const share = Math.floor(left * r.weight / totalWeight);
        const grant = Math.min(r.capBytes - r.allocationBytes, share);
        r.allocationBytes += grant;
        granted += grant;
      }
      left -= granted;
      if (granted === 0) {
        // Integer remainder: single bytes by weight, then userId.
        const sorted = [...active].sort((a, b) => b.weight - a.weight ||
          a.userId.localeCompare(b.userId));
        for (const r of sorted) {
          if (left <= 0) break;
          if (r.allocationBytes < r.capBytes) { r.allocationBytes++; left--; }
        }
        break;
      }
      active = candidates.filter(r => r.allocationBytes < r.capBytes);
    }
    return Math.max(0, left);
  };
  // Tier 1: self-sustaining users (verified contribution covers demand,
  // high reliability) are filled to demand before the weighted split —
  // legitimate intense use is not penalized for being intense.
  const established = rows.filter(r => !r.newcomer);
  const tier1 = established.filter(r =>
    r.contributedBytes >= r.demandBytes && r.demandBytes > 0 && r.reliability >= 0.9);
  remaining = fill(tier1, remaining);
  remaining = fill(established, remaining);
  void remaining;
  return Object.freeze(rows.map(r => Object.freeze({
    userId: r.userId, allocationBytes: r.allocationBytes, baseBytes: r.baseBytes,
    capBytes: r.capBytes, weight: r.weight, newcomer: r.newcomer })));
}

// ---------- Capacity + abuse prevention + anti-farm registry ----------
const RATE_OPS = ['upload', 'download', 'replication'];
export class FairResourceManager {
  #users = new Map();
  #chunks = new Map();       // chunkHash -> bytes (stored once globally)
  #contents = new Map();     // contentId -> record
  #normalized = new Map();   // normalizedHash -> contentId

  constructor(options = {}) {
    exactSubset(options, ['capacityBytes', 'baseQuotaBytes', 'chunkSizeBytes',
      'idleTtlMs', 'contributionRatio', 'maxPersonalBytes', 'safetyLayer',
      'now', 'rateLimits', 'newcomerBasePoolFraction', 'maxShareWhenContended'],
      'fair resource manager');
    const { capacityBytes, baseQuotaBytes = 0, chunkSizeBytes = 256 * 1024,
      idleTtlMs = 7 * DAY_MS, contributionRatio = 0.5,
      maxPersonalBytes = 10 * 1024 ** 3, safetyLayer = new ContentSafetyLayer(),
      now = () => Date.now(), rateLimits = {},
      newcomerBasePoolFraction = 0.1, maxShareWhenContended = 0.5 } = options;
    nonNegInt(capacityBytes, 'capacityBytes');
    if (capacityBytes < 1) throw new RangeError('capacityBytes must be positive');
    nonNegInt(baseQuotaBytes, 'baseQuotaBytes');
    if (!Number.isSafeInteger(chunkSizeBytes) || chunkSizeBytes < 256 ||
        chunkSizeBytes > 16 * 1024 * 1024) throw new RangeError('chunkSizeBytes 256..16MiB');
    if (!Number.isSafeInteger(idleTtlMs) || idleTtlMs < 1) throw new RangeError('idleTtlMs');
    if (typeof now !== 'function') throw new TypeError('now must be a function');
    if (!safetyLayer || typeof safetyLayer.inspectBeforeEncryption !== 'function') {
      throw new TypeError('safetyLayer must expose inspectBeforeEncryption');
    }
    this.capacityBytes = capacityBytes;
    this.baseQuotaBytes = baseQuotaBytes;
    this.chunkSizeBytes = chunkSizeBytes;
    this.idleTtlMs = idleTtlMs;
    this.contributionRatio = contributionRatio;
    this.maxPersonalBytes = maxPersonalBytes;
    this.safetyLayer = safetyLayer;
    this.now = now;
    this.newcomerBasePoolFraction = newcomerBasePoolFraction;
    this.maxShareWhenContended = maxShareWhenContended;
    this.rateLimits = {};
    for (const op of RATE_OPS) {
      const cfg = rateLimits[op] ?? { burstBytes: 1024 * 1024, refillBytesPerSec: 100 * 1024 };
      if (!Number.isSafeInteger(cfg.burstBytes) || cfg.burstBytes < 1 ||
          !Number.isFinite(cfg.refillBytesPerSec) || cfg.refillBytesPerSec <= 0) {
        throw new RangeError(`rateLimits.${op} invalid`);
      }
      this.rateLimits[op] = Object.freeze({ ...cfg });
    }
    this.storedBytes = 0; // unique chunk bytes physically stored
  }

  registerUser(userId, options = {}) {
    exactSubset(options, ['newcomer', 'reliability', 'bandwidthKiBps', 'accountAgeDays'],
      'register user');
    if (typeof userId !== 'string' || !userId) throw new TypeError('userId required');
    if (this.#users.has(userId)) return this.userSnapshot(userId);
    const reliability = options.reliability ?? 0.5;
    if (!Number.isFinite(reliability) || reliability < 0 || reliability > 1) {
      throw new RangeError('reliability must be 0..1');
    }
    this.#users.set(userId, {
      userId, newcomer: options.newcomer === true, reliability,
      bandwidthKiBps: options.bandwidthKiBps ?? 0,
      accountAgeDays: options.accountAgeDays ?? 0,
      reservedBytes: 0, logicalUsedBytes: 0, creditBytes: 0,
      reputationScore: 0, reputationAt: this.now(),
      rateViolations: 0, safetyMaliciousEvents: 0, safetyQuarantineEvents: 0,
      popFailures: 0, duplicateBytes: 0, uploadedBytes: 0,
      lastActivityAt: this.now(), buckets: {}, contents: new Set(),
      policy: new FairSharePolicy({ maxPersonalBytes: this.maxPersonalBytes,
        contributionRatio: this.contributionRatio,
        contributionTtlMs: 30 * DAY_MS, now: this.now }),
    });
    return this.userSnapshot(userId);
  }
  #user(userId) {
    if (!this.#users.has(userId)) this.registerUser(userId);
    return this.#users.get(userId);
  }
  #touch(user) { user.lastActivityAt = this.now(); }
  #decayedReputation(user) {
    const days = Math.max(0, (this.now() - user.reputationAt) / DAY_MS);
    return user.reputationScore * Math.pow(0.5, days / 30); // 30d half-life to neutral
  }
  recordVerifiedEvent(userId, delta) {
    if (!Number.isFinite(delta) || Math.abs(delta) > 100) throw new RangeError('delta');
    const user = this.#user(userId);
    user.reputationScore = Math.min(100, Math.max(-100,
      this.#decayedReputation(user) + delta));
    user.reputationAt = this.now();
    return user.reputationScore;
  }
  quotaBytes(userId) {
    const user = this.#user(userId);
    user.policy.setVerifiedContributionBytes(user.creditBytes);
    return this.baseQuotaBytes + user.policy.personalQuotaBytes();
  }
  creditBytes(userId) { return this.#user(userId).creditBytes; }

  // --- Capacity Manager ---
  totalReservedBytes() {
    return [...this.#users.values()].reduce((s, u) => s + u.reservedBytes, 0);
  }
  reserveCapacity(userId, bytes, options = {}) {
    exactSubset(options, ['allocationCapBytes'], 'reserve capacity');
    nonNegInt(bytes, 'bytes');
    const user = this.#user(userId);
    if (options.allocationCapBytes !== undefined &&
        user.reservedBytes + bytes > options.allocationCapBytes) {
      return Object.freeze({ ok: false, reason: 'allocation-cap-exceeded',
        reservedBytes: user.reservedBytes });
    }
    if (this.totalReservedBytes() + bytes > this.capacityBytes) {
      return Object.freeze({ ok: false, reason: 'capacity-exceeded',
        freeBytes: this.capacityBytes - this.totalReservedBytes() });
    }
    user.reservedBytes += bytes;
    this.#touch(user);
    return Object.freeze({ ok: true, reservedBytes: user.reservedBytes,
      freeBytes: this.capacityBytes - this.totalReservedBytes() });
  }
  releaseCapacity(userId, bytes) {
    nonNegInt(bytes, 'bytes');
    const user = this.#user(userId);
    // Never release below logical use: recovery trims headroom only.
    const releasable = Math.max(0, user.reservedBytes - user.logicalUsedBytes);
    const released = Math.min(bytes, releasable);
    user.reservedBytes -= released;
    return Object.freeze({ releasedBytes: released, reservedBytes: user.reservedBytes });
  }
  sweepIdle() {
    const now = this.now();
    let freedBytes = 0;
    const trimmed = [];
    for (const user of this.#users.values()) {
      if (now - user.lastActivityAt < this.idleTtlMs) continue;
      const target = Math.min(user.reservedBytes,
        Math.max(user.logicalUsedBytes, this.#physicalBytesOf(user)));
      if (target < user.reservedBytes) {
        freedBytes += user.reservedBytes - target;
        trimmed.push(Object.freeze({ userId: user.userId,
          freedBytes: user.reservedBytes - target, reservedBytes: target }));
        user.reservedBytes = target;
      }
    }
    return Object.freeze({ freedBytes, trimmed: Object.freeze(trimmed),
      freeBytes: this.capacityBytes - this.totalReservedBytes() });
  }
  #physicalBytesOf(user) {
    let total = 0;
    for (const contentId of user.contents) {
      total += this.#contents.get(contentId)?.uniqueBytes ?? 0;
    }
    return total;
  }
  allocate(demands) {
    const users = demands.map(d => {
      const user = this.#user(d.userId);
      return { userId: d.userId, demandBytes: d.demandBytes,
        contributedBytes: user.creditBytes, reliability: user.reliability,
        bandwidthKiBps: user.bandwidthKiBps, newcomer: user.newcomer,
        reputationScore: this.#decayedReputation(user) };
    });
    return allocateFairShare(users, this.capacityBytes, {
      baseQuotaBytes: this.baseQuotaBytes,
      newcomerBasePoolFraction: this.newcomerBasePoolFraction,
      maxShareWhenContended: this.maxShareWhenContended });
  }

  // --- Abuse prevention: classification + rate limits ---
  classify(userId, evidence = {}) {
    exactSubset(evidence, ['rateViolations', 'duplicateRatio', 'idleReservedRatio',
      'safetyMaliciousEvents', 'popFailures', 'reliability'], 'classify evidence');
    const user = this.#user(userId);
    const duplicateRatio = evidence.duplicateRatio ??
      (user.uploadedBytes > 0 ? user.duplicateBytes / user.uploadedBytes : 0);
    const idleReservedRatio = evidence.idleReservedRatio ??
      (user.reservedBytes > 0
        ? Math.max(0, user.reservedBytes - user.logicalUsedBytes) / user.reservedBytes : 0);
    const metrics = Object.freeze({
      logicalUsedBytes: user.logicalUsedBytes, creditBytes: user.creditBytes,
      contributionRatio: user.creditBytes / Math.max(1, user.logicalUsedBytes),
      reliability: evidence.reliability ?? user.reliability,
      duplicateRatio, idleReservedRatio,
      rateViolations: evidence.rateViolations ?? user.rateViolations,
      safetyMaliciousEvents: evidence.safetyMaliciousEvents ?? user.safetyMaliciousEvents,
      popFailures: evidence.popFailures ?? user.popFailures,
      reputationScore: this.#decayedReputation(user), newcomer: user.newcomer });
    let classification; let measures; const reasons = [];
    if (metrics.safetyMaliciousEvents > 0 || metrics.popFailures > 0) {
      classification = 'malicious-proven';
      measures = Object.freeze({ rateMultiplier: 0, allocationWeightMultiplier: 0,
        suspendNewUploads: true, preserveExistingFiles: true,
        governanceReferral: true });
      if (metrics.safetyMaliciousEvents > 0) reasons.push('safety-blocklist-or-revoked-hit');
      if (metrics.popFailures > 0) reasons.push('proof-of-possession-failed-after-credit');
    } else if (metrics.rateViolations >= 5) {
      classification = 'abusive';
      measures = Object.freeze({ rateMultiplier: 0.25, allocationWeightMultiplier: 0.5,
        suspendNewUploads: false, preserveExistingFiles: true,
        governanceReferral: false });
      reasons.push('repeated-rate-limit-violations');
    } else if (duplicateRatio >= 0.5 || idleReservedRatio >= 0.7) {
      classification = 'inefficient';
      measures = Object.freeze({ rateMultiplier: 0.75, allocationWeightMultiplier: 1,
        suspendNewUploads: false, preserveExistingFiles: true,
        governanceReferral: false, trimIdleReservation: true });
      if (duplicateRatio >= 0.5) reasons.push('duplicate-or-padding-heavy-uploads');
      if (idleReservedRatio >= 0.7) reasons.push('idle-reservation');
    } else if (user.logicalUsedBytes >= this.baseQuotaBytes &&
        metrics.contributionRatio >= 0.5 && metrics.reliability >= 0.9 &&
        duplicateRatio < 0.2) {
      classification = 'legitimate-intense';
      measures = Object.freeze({ rateMultiplier: 4, allocationWeightMultiplier: 1,
        suspendNewUploads: false, preserveExistingFiles: true,
        governanceReferral: false });
      reasons.push('intense-use-covered-by-verified-contribution');
    } else {
      classification = 'regular';
      measures = Object.freeze({ rateMultiplier: user.newcomer ? 1 : 2,
        allocationWeightMultiplier: 1, suspendNewUploads: false,
        preserveExistingFiles: true, governanceReferral: false });
      reasons.push(user.newcomer ? 'newcomer-base-tier' : 'within-fair-use');
    }
    return Object.freeze({ userId, classification, measures,
      reasons: Object.freeze(reasons), metrics });
  }
  appeal(userId, correctedEvidence = {}) {
    const user = this.#user(userId);
    // Contestable: corrected evidence replaces the counters it names.
    for (const field of ['rateViolations', 'safetyMaliciousEvents', 'popFailures']) {
      if (correctedEvidence[field] !== undefined) {
        nonNegInt(correctedEvidence[field], field);
        user[field] = correctedEvidence[field];
      }
    }
    return this.classify(userId, correctedEvidence);
  }
  tryConsume(userId, operation, bytes) {
    if (!RATE_OPS.includes(operation)) throw new TypeError(`operation must be ${RATE_OPS.join('/')}`);
    nonNegInt(bytes, 'bytes');
    const user = this.#user(userId);
    const { measures } = this.classify(userId);
    const cfg = this.rateLimits[operation];
    const burst = Math.floor(cfg.burstBytes * measures.rateMultiplier);
    const refill = cfg.refillBytesPerSec * measures.rateMultiplier;
    const now = this.now();
    let bucket = user.buckets[operation];
    if (!bucket) bucket = user.buckets[operation] = { tokens: burst, at: now };
    bucket.tokens = Math.min(burst, bucket.tokens + refill * (now - bucket.at) / 1000);
    bucket.at = now;
    if (bytes <= bucket.tokens) {
      bucket.tokens -= bytes;
      this.#touch(user);
      return Object.freeze({ ok: true, operation, remainingBytes: Math.floor(bucket.tokens),
        rateMultiplier: measures.rateMultiplier });
    }
    user.rateViolations++;
    return Object.freeze({ ok: false, operation, reason: 'rate-limited',
      retryAfterMs: refill > 0 ? Math.ceil((bytes - bucket.tokens) / refill * 1000) : Infinity,
      rateMultiplier: measures.rateMultiplier });
  }

  // --- Anti-farm content registry ---
  registerContent(ownerId, content, options = {}) {
    exactSubset(options, ['fileName', 'declaredMimeType', 'targetReplicas'],
      'register content');
    const owner = this.#user(ownerId);
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(content ?? []);
    const safety = this.safetyLayer.inspectBeforeEncryption(buf,
      { fileName: options.fileName, declaredMimeType: options.declaredMimeType });
    if (safety.decision !== 'admit') {
      if (safety.reasons.includes('blocklisted-hash') ||
          safety.reasons.includes('revoked-content')) owner.safetyMaliciousEvents++;
      else owner.safetyQuarantineEvents++;
      return Object.freeze({ ok: false, reason: 'content-safety',
        decision: safety.decision, reasons: safety.reasons,
        storedBytes: 0, logicalBytes: 0, creditBytes: 0 });
    }
    if (this.classify(ownerId).measures.suspendNewUploads) {
      return Object.freeze({ ok: false, reason: 'uploads-suspended',
        storedBytes: 0, logicalBytes: 0, creditBytes: 0 });
    }
    const chunkHashes = [];
    const chunkSizes = [];
    for (let off = 0; off < buf.length; off += this.chunkSizeBytes) {
      const chunk = buf.subarray(off, Math.min(off + this.chunkSizeBytes, buf.length));
      chunkHashes.push(sha256(chunk));
      chunkSizes.push(chunk.length);
    }
    if (buf.length === 0) { chunkHashes.push(sha256(buf)); chunkSizes.push(0); }
    const contentId = sha256(Buffer.from(chunkHashes.join(':')));
    // Normalized form strips trailing zero padding: padding
    // variants of a known file are near-duplicates, not new content.
    let normalizedEnd = buf.length;
    while (normalizedEnd > 0 && buf[normalizedEnd - 1] === 0) {
      normalizedEnd--;
    }
    const normalizedHash = sha256(buf.subarray(0, normalizedEnd));
    const uniqueInFile = new Map();
    chunkHashes.forEach((h, i) => { if (!uniqueInFile.has(h)) uniqueInFile.set(h, chunkSizes[i]); });
    const uniqueBytes = [...uniqueInFile.values()].reduce((a, b) => a + b, 0);
    const newChunks = [...uniqueInFile.entries()].filter(([h]) => !this.#chunks.has(h));
    const newStoredBytes = newChunks.reduce((s, [, n]) => s + n, 0);
    const knownChunkRatio = buf.length > 0
      ? 1 - newStoredBytes / Math.max(1, uniqueBytes) : 1;
    const existing = this.#contents.get(contentId);
    const normalizedOwner = this.#normalized.get(normalizedHash);
    const paddingVariantOf = normalizedOwner && normalizedOwner !== contentId
      ? normalizedOwner : null;
    owner.uploadedBytes += buf.length;
    owner.duplicateBytes += Math.max(0, buf.length - newStoredBytes);
    if (paddingVariantOf) {
      return Object.freeze({ ok: true, contentId: paddingVariantOf, duplicate: false,
        nearDuplicate: true, reason: 'padding-variant-of-known-content',
        storedBytes: 0, logicalBytes: 0, creditBytes: 0, reservedBytes: 0 });
    }
    const nearDuplicate = !existing && knownChunkRatio >= 0.9 && buf.length > 0;
    const logicalBytes = owner.contents.has(contentId) ? 0 : normalizedEnd;
    if (owner.logicalUsedBytes + logicalBytes > this.quotaBytes(ownerId)) {
      return Object.freeze({ ok: false, reason: 'logical-quota-exceeded',
        quotaBytes: this.quotaBytes(ownerId), logicalUsedBytes: owner.logicalUsedBytes,
        storedBytes: 0, logicalBytes: 0, creditBytes: 0 });
    }
    if (this.storedBytes + newStoredBytes > this.capacityBytes) {
      return Object.freeze({ ok: false, reason: 'capacity-exceeded',
        storedBytes: 0, logicalBytes: 0, creditBytes: 0 });
    }
    for (const [h, n] of newChunks) this.#chunks.set(h, n);
    this.storedBytes += newStoredBytes;
    if (!existing) {
      this.#contents.set(contentId, { contentId, owners: new Set([ownerId]),
        uniqueBytes, logicalBytes: normalizedEnd, chunkHashes,
        targetReplicas: options.targetReplicas ?? 3, replicas: new Map(),
        commitment: buf.length > 0 ? createStorageCommitment(buf,
          { leafSize: Math.min(4096, Math.max(256, this.chunkSizeBytes)) }) : null });
      this.#normalized.set(normalizedHash, contentId);
    } else {
      existing.owners.add(ownerId);
    }
    owner.contents.add(contentId);
    owner.logicalUsedBytes += logicalBytes;
    owner.reservedBytes = Math.max(owner.reservedBytes,
      Math.min(this.capacityBytes, owner.logicalUsedBytes));
    this.#touch(owner);
    return Object.freeze({ ok: true, contentId, duplicate: Boolean(existing),
      nearDuplicate, storedBytes: newStoredBytes, logicalBytes,
      uniqueBytes, creditBytes: 0, reservedBytes: newStoredBytes });
  }

  recordReplica(options = {}) {
    exactSubset(options, ['hostId', 'contentId', 'currentReplicaCount',
      'targetReplicaCount', 'proofPassed'], 'record replica');
    const { hostId, contentId, proofPassed } = options;
    const host = this.#user(hostId);
    const content = this.#contents.get(contentId);
    if (!content) return Object.freeze({ ok: false, reason: 'unknown-content', creditBytes: 0 });
    const target = options.targetReplicaCount ?? content.targetReplicas;
    const current = options.currentReplicaCount ?? content.replicas.size;
    nonNegInt(target, 'targetReplicaCount'); nonNegInt(current, 'currentReplicaCount');
    if (content.owners.has(hostId)) {
      return Object.freeze({ ok: true, reason: 'own-content-no-credit', creditBytes: 0 });
    }
    if (content.replicas.has(hostId)) {
      return Object.freeze({ ok: true, reason: 'duplicate-replica-no-credit', creditBytes: 0 });
    }
    if (current >= target) {
      return Object.freeze({ ok: true, reason: 'replica-not-needed', creditBytes: 0 });
    }
    if (proofPassed !== true) {
      return Object.freeze({ ok: false, reason: 'proof-of-possession-required', creditBytes: 0 });
    }
    const creditBytes = content.uniqueBytes; // unique bytes only, never padded/logical
    content.replicas.set(hostId, creditBytes);
    host.creditBytes += creditBytes;
    this.#touch(host);
    return Object.freeze({ ok: true, reason: 'verified-needed-replica', creditBytes,
      totalCreditBytes: host.creditBytes });
  }

  /** Random proof-of-possession audit of a credited replica. */
  auditReplica(options = {}) {
    exactSubset(options, ['hostId', 'contentId', 'data', 'sampleCount'], 'audit replica');
    const { hostId, contentId, data, sampleCount = 3 } = options;
    const host = this.#user(hostId);
    const content = this.#contents.get(contentId);
    if (!content?.commitment) {
      return Object.freeze({ ok: false, reason: 'unknown-content', creditRevokedBytes: 0 });
    }
    const challenge = createStorageChallenge(
      { commitment: content.commitment, sampleCount });
    let verified = false;
    try {
      const response = answerStorageChallenge(
        Buffer.isBuffer(data) ? data : Buffer.from(data ?? []), challenge);
      verified = verifyStorageChallengeResponse({ challenge, response }).ok === true;
    } catch { verified = false; }
    if (verified) {
      this.recordVerifiedEvent(hostId, 1);
      return Object.freeze({ ok: true, reason: 'proof-of-possession-passed',
        creditRevokedBytes: 0 });
    }
    const credited = content.replicas.get(hostId) ?? 0;
    if (credited > 0) {
      content.replicas.delete(hostId);
      host.creditBytes = Math.max(0, host.creditBytes - credited);
      host.popFailures++;
    }
    return Object.freeze({ ok: false, reason: 'proof-of-possession-failed',
      creditRevokedBytes: credited });
  }
  selectAuditTargets(count, rng = Math.random) {
    const credited = [];
    for (const content of this.#contents.values()) {
      for (const hostId of content.replicas.keys()) {
        credited.push(Object.freeze({ hostId, contentId: content.contentId }));
      }
    }
    const shuffled = [...credited];
    for (let i = shuffled.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
    }
    return Object.freeze(shuffled.slice(0, Math.max(0, count)));
  }

  // Persistence (optimization cycles 9+11): user credit/reservation/
  // abuse counters/reputation AND the content/chunk anti-farm
  // registry (owners, replicas credited, normalized hashes, storage
  // commitments) survive restart, so dedup, replica credit and
  // proof-of-possession audits keep working instead of resetting.
  // Schema 1 (cycle 9, users only) still restores with empty registry.
  exportState() {
    const users = [...this.#users.values()]
      .sort((a, b) => a.userId.localeCompare(b.userId))
      .map(u => ({ userId: u.userId, newcomer: u.newcomer,
        reliability: u.reliability, bandwidthKiBps: u.bandwidthKiBps,
        accountAgeDays: u.accountAgeDays, reservedBytes: u.reservedBytes,
        logicalUsedBytes: u.logicalUsedBytes, creditBytes: u.creditBytes,
        reputationScore: u.reputationScore, reputationAt: u.reputationAt,
        rateViolations: u.rateViolations,
        safetyMaliciousEvents: u.safetyMaliciousEvents,
        safetyQuarantineEvents: u.safetyQuarantineEvents,
        popFailures: u.popFailures, duplicateBytes: u.duplicateBytes,
        uploadedBytes: u.uploadedBytes, lastActivityAt: u.lastActivityAt,
        buckets: Object.fromEntries(Object.entries(u.buckets)
          .map(([op, b]) => [op, { tokens: b.tokens, at: b.at }])),
        contents: [...u.contents].sort() }));
    const normalizedByContent = new Map(
      [...this.#normalized.entries()].map(([hash, id]) => [id, hash]));
    const contents = [...this.#contents.values()]
      .sort((a, b) => a.contentId.localeCompare(b.contentId))
      .map(c => ({ contentId: c.contentId, owners: [...c.owners].sort(),
        uniqueBytes: c.uniqueBytes, logicalBytes: c.logicalBytes,
        normalizedHash: normalizedByContent.get(c.contentId) ?? null,
        chunkHashes: [...c.chunkHashes],
        targetReplicas: c.targetReplicas,
        replicas: [...c.replicas.entries()].sort(([a], [b]) => a.localeCompare(b))
          .map(([hostId, creditBytes]) => ({ hostId, creditBytes })),
        commitment: c.commitment ? { ...c.commitment } : null }));
    const chunks = [...this.#chunks.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([hash, bytes]) => ({ hash, bytes }));
    return Object.freeze({ schema: 2, users: Object.freeze(users),
      contents: Object.freeze(contents), chunks: Object.freeze(chunks),
      storedBytes: this.storedBytes });
  }
  restoreState(state) {
    if (this.#users.size > 0 || this.#contents.size > 0) {
      throw new Error('fair state restore requires an empty manager');
    }
    const HEX64 = /^[a-f0-9]{64}$/;
    const userFields = ['userId', 'newcomer', 'reliability', 'bandwidthKiBps',
      'accountAgeDays', 'reservedBytes', 'logicalUsedBytes', 'creditBytes',
      'reputationScore', 'reputationAt', 'rateViolations',
      'safetyMaliciousEvents', 'safetyQuarantineEvents', 'popFailures',
      'duplicateBytes', 'uploadedBytes', 'lastActivityAt', 'buckets'];
    const intFields = ['reservedBytes', 'logicalUsedBytes', 'creditBytes',
      'rateViolations', 'safetyMaliciousEvents', 'safetyQuarantineEvents',
      'popFailures', 'duplicateBytes', 'uploadedBytes'];
    const bad = () => { throw new TypeError('invalid fair state'); };
    const exact = (v, fields) => !!v && typeof v === 'object' &&
      !Array.isArray(v) && Reflect.ownKeys(v).length === fields.length &&
      fields.every(f => Object.hasOwn(v, f));
    if (!state || typeof state !== 'object' || Array.isArray(state) ||
        ![1, 2].includes(state.schema) || !Array.isArray(state.users) ||
        state.users.length > 100_000) bad();
    const schema2 = state.schema === 2;
    if (schema2 ? !exact(state, ['schema', 'users', 'contents', 'chunks', 'storedBytes']) ||
        !Array.isArray(state.contents) || state.contents.length > 100_000 ||
        !Array.isArray(state.chunks) || state.chunks.length > 1_000_000 ||
        !Number.isSafeInteger(state.storedBytes) || state.storedBytes < 0 ||
        state.storedBytes > this.capacityBytes
      : !exact(state, ['schema', 'users'])) bad();
    const fields = schema2 ? [...userFields, 'contents'] : userFields;
    const seen = new Set(); let totalReserved = 0;
    for (const u of state.users) {
      if (!exact(u, fields) ||
          typeof u.userId !== 'string' || !u.userId || u.userId.length > 256 ||
          seen.has(u.userId) || typeof u.newcomer !== 'boolean' ||
          !Number.isFinite(u.reliability) || u.reliability < 0 || u.reliability > 1 ||
          !Number.isFinite(u.bandwidthKiBps) || u.bandwidthKiBps < 0 ||
          !Number.isFinite(u.accountAgeDays) || u.accountAgeDays < 0 ||
          !Number.isFinite(u.reputationScore) ||
          u.reputationScore < -100 || u.reputationScore > 100 ||
          !Number.isSafeInteger(u.reputationAt) || u.reputationAt < 0 ||
          !Number.isSafeInteger(u.lastActivityAt) || u.lastActivityAt < 0 ||
          intFields.some(f => !Number.isSafeInteger(u[f]) || u[f] < 0) ||
          !u.buckets || typeof u.buckets !== 'object' || Array.isArray(u.buckets) ||
          Object.entries(u.buckets).some(([op, b]) => !RATE_OPS.includes(op) ||
            !exact(b, ['tokens', 'at']) ||
            !Number.isFinite(b.tokens) || b.tokens < 0 ||
            !Number.isSafeInteger(b.at) || b.at < 0) ||
          (schema2 && (!Array.isArray(u.contents) ||
            u.contents.some(id => typeof id !== 'string' || !HEX64.test(id)) ||
            new Set(u.contents).size !== u.contents.length))) bad();
      seen.add(u.userId); totalReserved += u.reservedBytes;
    }
    if (totalReserved > this.capacityBytes) bad();
    // Registry cross-validation (schema 2): every derived number must
    // recompute from the chunk table, so a tampered file cannot mint
    // credit, shrink logical use or orphan chunks.
    const chunks = new Map(); const contents = new Map();
    const normalized = new Map();
    if (schema2) {
      let chunkBytesTotal = 0;
      for (const c of state.chunks) {
        if (!exact(c, ['hash', 'bytes']) || !HEX64.test(c.hash ?? '') ||
            chunks.has(c.hash) || !Number.isSafeInteger(c.bytes) ||
            c.bytes < 0 || c.bytes > 16 * 1024 * 1024) bad();
        chunks.set(c.hash, c.bytes); chunkBytesTotal += c.bytes;
      }
      if (chunkBytesTotal !== state.storedBytes) bad();
      const referenced = new Set(); let totalHashes = 0;
      const ownedLogical = new Map(); const replicaCredit = new Map();
      for (const c of state.contents) {
        if (!exact(c, ['contentId', 'owners', 'uniqueBytes', 'logicalBytes',
              'normalizedHash', 'chunkHashes', 'targetReplicas', 'replicas',
              'commitment']) ||
            !HEX64.test(c.contentId ?? '') || contents.has(c.contentId) ||
            !Array.isArray(c.owners) || c.owners.length < 1 ||
            new Set(c.owners).size !== c.owners.length ||
            c.owners.some(id => !seen.has(id)) ||
            !Number.isSafeInteger(c.uniqueBytes) || c.uniqueBytes < 0 ||
            !Number.isSafeInteger(c.logicalBytes) || c.logicalBytes < 0 ||
            !HEX64.test(c.normalizedHash ?? '') ||
            normalized.has(c.normalizedHash) ||
            !Array.isArray(c.chunkHashes) || c.chunkHashes.length < 1 ||
            c.chunkHashes.length > 1_000_000 ||
            c.chunkHashes.some(h => !chunks.has(h)) ||
            !Number.isSafeInteger(c.targetReplicas) ||
            c.targetReplicas < 0 || c.targetReplicas > 1_000_000 ||
            !Array.isArray(c.replicas) ||
            sha256(Buffer.from(c.chunkHashes.join(':'))) !== c.contentId) bad();
        totalHashes += c.chunkHashes.length;
        if (totalHashes > 2_000_000) bad();
        const unique = new Map(c.chunkHashes.map(h => [h, chunks.get(h)]));
        const occurrenceBytes = c.chunkHashes
          .reduce((sum, h) => sum + chunks.get(h), 0);
        if ([...unique.values()].reduce((a, b) => a + b, 0) !== c.uniqueBytes ||
            c.logicalBytes > occurrenceBytes) bad();
        if (c.commitment === null) {
          if (occurrenceBytes !== 0 || c.logicalBytes !== 0) bad();
        } else if (!exact(c.commitment, ['version', 'root', 'byteLength',
              'leafSize', 'leafCount']) || c.commitment.version !== 1 ||
            !HEX64.test(c.commitment.root ?? '') ||
            c.commitment.byteLength !== occurrenceBytes ||
            !Number.isSafeInteger(c.commitment.leafSize) ||
            c.commitment.leafSize < 256 || c.commitment.leafSize > 65_536 ||
            c.commitment.leafCount !==
              Math.ceil(c.commitment.byteLength / c.commitment.leafSize)) bad();
        const hosts = new Set();
        for (const r of c.replicas) {
          if (!exact(r, ['hostId', 'creditBytes']) || !seen.has(r.hostId) ||
              hosts.has(r.hostId) || c.owners.includes(r.hostId) ||
              r.creditBytes !== c.uniqueBytes) bad();
          hosts.add(r.hostId);
          replicaCredit.set(r.hostId,
            (replicaCredit.get(r.hostId) ?? 0) + r.creditBytes);
        }
        for (const h of unique.keys()) referenced.add(h);
        for (const ownerId of c.owners) {
          ownedLogical.set(ownerId,
            (ownedLogical.get(ownerId) ?? 0) + c.logicalBytes);
        }
        contents.set(c.contentId, { contentId: c.contentId,
          owners: new Set(c.owners), uniqueBytes: c.uniqueBytes,
          logicalBytes: c.logicalBytes, chunkHashes: [...c.chunkHashes],
          targetReplicas: c.targetReplicas,
          replicas: new Map(c.replicas.map(r => [r.hostId, r.creditBytes])),
          commitment: c.commitment ? Object.freeze({ ...c.commitment }) : null });
        normalized.set(c.normalizedHash, c.contentId);
      }
      if (referenced.size !== chunks.size) bad(); // no phantom chunks
      for (const u of state.users) {
        const owned = state.contents
          .filter(c => c.owners.includes(u.userId))
          .map(c => c.contentId).sort();
        if (JSON.stringify([...u.contents].sort()) !== JSON.stringify(owned) ||
            u.logicalUsedBytes < (ownedLogical.get(u.userId) ?? 0) ||
            u.creditBytes < (replicaCredit.get(u.userId) ?? 0)) bad();
      }
    }
    // Atomic: fully validated above; build into fresh maps, then swap.
    const users = new Map();
    for (const u of state.users) {
      const { contents: owned, ...rest } = u;
      users.set(u.userId, { ...rest,
        buckets: Object.fromEntries(Object.entries(u.buckets)
          .map(([op, b]) => [op, { ...b }])),
        contents: new Set(schema2 ? owned : []),
        policy: new FairSharePolicy({ maxPersonalBytes: this.maxPersonalBytes,
          contributionRatio: this.contributionRatio,
          contributionTtlMs: 30 * DAY_MS, now: this.now }) });
    }
    this.#users = users;
    this.#contents = contents;
    this.#chunks = chunks;
    this.#normalized = normalized;
    this.storedBytes = schema2 ? state.storedBytes : 0;
    return users.size;
  }

  /**
   * Read-only quota-drift audit: recomputes every derived counter from the
   * content/chunk registry and reports mismatches instead of silently
   * trusting stored totals. Detects credit not backed by credited replicas
   * (or vice versa), logical use not backed by owned contents, stored
   * bytes diverging from the chunk table, reservations over capacity, and
   * users over quota (e.g. after credit revocation shrank their quota).
   * Never mutates state and never mints/removes credit: reconciliation is
   * an operator decision on top of this report.
   */
  auditQuotaDrift() {
    const ownedLogical = new Map(); const replicaCredit = new Map();
    for (const content of this.#contents.values()) {
      for (const ownerId of content.owners) {
        ownedLogical.set(ownerId,
          (ownedLogical.get(ownerId) ?? 0) + content.logicalBytes);
      }
      for (const [hostId, credit] of content.replicas) {
        replicaCredit.set(hostId, (replicaCredit.get(hostId) ?? 0) + credit);
      }
    }
    const chunkBytes = [...this.#chunks.values()].reduce((a, b) => a + b, 0);
    const drift = [];
    const users = [...this.#users.values()]
      .sort((a, b) => a.userId.localeCompare(b.userId))
      .map(user => {
        const quotaBytes = this.quotaBytes(user.userId);
        const row = Object.freeze({ userId: user.userId,
          logicalUsedBytes: user.logicalUsedBytes,
          ownedLogicalBytes: ownedLogical.get(user.userId) ?? 0,
          logicalDriftBytes: user.logicalUsedBytes -
            (ownedLogical.get(user.userId) ?? 0),
          creditBytes: user.creditBytes,
          replicaCreditBytes: replicaCredit.get(user.userId) ?? 0,
          creditDriftBytes: user.creditBytes -
            (replicaCredit.get(user.userId) ?? 0),
          reservedBytes: user.reservedBytes, quotaBytes,
          overQuotaBytes: Math.max(0, user.logicalUsedBytes - quotaBytes) });
        if (row.logicalDriftBytes !== 0) {
          drift.push(Object.freeze({ kind: 'logical-mismatch',
            userId: user.userId, bytes: row.logicalDriftBytes }));
        }
        if (row.creditDriftBytes !== 0) {
          drift.push(Object.freeze({ kind: 'credit-mismatch',
            userId: user.userId, bytes: row.creditDriftBytes }));
        }
        if (row.overQuotaBytes > 0) {
          drift.push(Object.freeze({ kind: 'over-quota',
            userId: user.userId, bytes: row.overQuotaBytes }));
        }
        return row;
      });
    const totalReservedBytes = this.totalReservedBytes();
    if (chunkBytes !== this.storedBytes) {
      drift.push(Object.freeze({ kind: 'stored-mismatch', userId: null,
        bytes: this.storedBytes - chunkBytes }));
    }
    if (totalReservedBytes > this.capacityBytes) {
      drift.push(Object.freeze({ kind: 'reserved-over-capacity',
        userId: null, bytes: totalReservedBytes - this.capacityBytes }));
    }
    return Object.freeze({ ok: drift.length === 0,
      drift: Object.freeze(drift), users: Object.freeze(users),
      totals: Object.freeze({ capacityBytes: this.capacityBytes,
        storedBytes: this.storedBytes, chunkBytes, totalReservedBytes,
        freeBytes: this.capacityBytes - totalReservedBytes }) });
  }

  userSnapshot(userId) {
    const user = this.#user(userId);
    return Object.freeze({ userId, newcomer: user.newcomer,
      reservedBytes: user.reservedBytes, logicalUsedBytes: user.logicalUsedBytes,
      creditBytes: user.creditBytes, quotaBytes: this.quotaBytes(userId),
      reputationScore: this.#decayedReputation(user),
      classification: this.classify(userId).classification });
  }
  snapshot() {
    return Object.freeze({ capacityBytes: this.capacityBytes,
      storedBytes: this.storedBytes, reservedBytes: this.totalReservedBytes(),
      freeBytes: this.capacityBytes - this.totalReservedBytes(),
      users: this.#users.size, contents: this.#contents.size,
      chunks: this.#chunks.size });
  }
}
