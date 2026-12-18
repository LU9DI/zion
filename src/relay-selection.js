// Relay selection + failover (docs/PEER_DISCOVERY.md, "Relay selection").
// Pure ranking over operator/discovery-supplied candidates; dialing and
// registration stay with the caller (bootstrap-join registerWithRelayPool).
//
// Anti-eclipse posture, honestly bounded: identity creation is free, so
// no ranking makes a Sybil relay expensive. What selection CAN do is
// refuse to let one network neighbourhood or one introducer fill the
// whole failover set: per-subnet and per-introducer caps, a minimum
// distinct-subnet count reported (never faked) when unmet, exclusion of
// self/expired/private endpoints, health-based demotion with cooldown
// after failures, and a locally-seeded tie-break so an attacker who
// knows the candidate list cannot predict/control the exact order.
// A candidate is only ever a signed announcement (verified by caller /
// PeerBook); selection never trusts a relay with content -- see the
// E2E encryption in peer-relay.js.
import { createHash, randomBytes } from 'node:crypto';
import { classifyHost } from './peer-discovery.js';

const NODE_ID = /^[a-f0-9]{64}$/;
// Optional authorizeRelay(nodeId): synchronous voucher admission
// (docs/relay-selection-authorizer.md). Exact true admits; false,
// non-true (incl. Promise) or throw fail closed.
const admitted = (authorizeRelay, nodeId) => {
  if (!authorizeRelay) return true;
  try { return authorizeRelay(nodeId) === true; } catch { return false; }
};
// Optional revokedNodeIds tombstones (array snapshot or live Set,
// docs/relay-tombstone-register-failover.md): win over authorizeRelay.
export const checkRevoked = v => {
  if (v === null || v === undefined) return null;
  const ids = v instanceof Set ? [...v] : v;
  if (!Array.isArray(ids) || ids.length > 4096 ||
      ids.some(id => typeof id !== 'string' || id.length > 128)) {
    throw new TypeError('revokedNodeIds must be an array/Set of at most 4096 bounded strings');
  }
  return v instanceof Set ? v : new Set(ids);
};
const checkAuthorizer = v => {
  if (v !== null && v !== undefined && typeof v !== 'function') {
    throw new TypeError('authorizeRelay must be a function');
  }
  return v ?? null;
};
const boundedInt = (v, name, lo, hi) => {
  if (!Number.isSafeInteger(v) || v < lo || v > hi) {
    throw new RangeError(`${name} must be an integer in [${lo}, ${hi}]`);
  }
  return v;
};

/**
 * Health tracker: EWMA latency + consecutive-failure cooldown with
 * exponential backoff. Bounded size, fail-closed on a broken clock.
 * record(nodeId, {ok, latencyMs}); snapshot(nodeId) -> frozen view.
 * Churn recovery: entries are kept least-recently-recorded first; when
 * full, only entries whose cooldown has expired AND that have been idle
 * for at least maxCooldownMs are pruned to admit a new relay. Live
 * cooldowns are never evicted, so a flood of fresh identities cannot
 * wash out a failing relay's demotion, and dead identities cannot
 * permanently block health tracking for relays that arrive later.
 *
 * Opt-in aging (`staleAfterMs`, default off, docs/relay-health-aging.md):
 * without it a failure streak and a stale EWMA demote a relay forever --
 * cooldown expiry alone never rehabilitates it below a never-tried
 * identity, and an old fast EWMA outranks fresh relays indefinitely.
 * With it, an entry idle for at least staleAfterMs whose cooldown has
 * expired reads as neutral (streak 0, no EWMA, `stale: true`; lifetime
 * counts preserved) and the next record starts from that neutral state.
 * Aging never shortens a live cooldown: staleAfterMs must be at least
 * maxCooldownMs, a backwards/broken clock never ages an entry, and the
 * health clock (not selectRelays' `now`) governs aging.
 */
export function createRelayHealth(options = {}) {
  const known = ['maxEntries', 'baseCooldownMs', 'maxCooldownMs', 'now',
    'staleAfterMs'];
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) {
    throw new TypeError('Unknown relay health option');
  }
  const maxEntries = boundedInt(options.maxEntries ?? 1024, 'maxEntries', 1, 100_000);
  const baseCooldownMs = boundedInt(options.baseCooldownMs ?? 30_000,
    'baseCooldownMs', 100, 3_600_000);
  const maxCooldownMs = boundedInt(options.maxCooldownMs ?? 1_800_000,
    'maxCooldownMs', baseCooldownMs, 86_400_000);
  const staleAfterMs = options.staleAfterMs === undefined ||
      options.staleAfterMs === null ? null
    : boundedInt(options.staleAfterMs, 'staleAfterMs',
        maxCooldownMs, 30 * 86_400_000);
  const now = options.now ?? (() => Date.now());
  if (typeof now !== 'function') throw new TypeError('Invalid relay health clock');
  const entries = new Map(); // nodeId -> {ok, fail, streak, ewmaMs, cooldownUntil, lastAt}
  const isStale = (e, at) => staleAfterMs !== null &&
    Number.isSafeInteger(at) && at - e.lastAt >= staleAfterMs &&
    e.cooldownUntil <= at;
  return Object.freeze({
    record(nodeId, { ok, latencyMs } = {}) {
      if (!NODE_ID.test(nodeId ?? '') || typeof ok !== 'boolean') {
        throw new TypeError('Invalid relay health record');
      }
      const at = now();
      if (!Number.isSafeInteger(at)) return false; // broken clock: no state change
      let e = entries.get(nodeId);
      if (!e) {
        if (entries.size >= maxEntries) {
          // Prune expired, long-idle entries from the
          // least-recently-recorded end. The scan is capped so a flood
          // of fresh identities cannot turn each record into an
          // O(maxEntries) walk; live entries are skipped, never evicted.
          let scanned = 0;
          for (const [id, old] of entries) {
            if (entries.size < maxEntries || scanned++ >= 64) break;
            if (old.cooldownUntil <= at && at - old.lastAt >= maxCooldownMs) {
              entries.delete(id);
            }
          }
          if (entries.size >= maxEntries) return false; // bounded, never evict live state
        }
        e = { ok: 0, fail: 0, streak: 0, ewmaMs: null, cooldownUntil: 0, lastAt: at };
        entries.set(nodeId, e);
      } else {
        entries.delete(nodeId); // refresh LRU position on every record
        entries.set(nodeId, e);
        if (isStale(e, at)) { // aged out: next result starts neutral
          e.streak = 0; e.ewmaMs = null; e.cooldownUntil = 0;
        }
      }
      e.lastAt = at;
      if (ok) {
        e.ok++; e.streak = 0; e.cooldownUntil = 0;
        if (Number.isFinite(latencyMs) && latencyMs >= 0) {
          e.ewmaMs = e.ewmaMs === null ? latencyMs : e.ewmaMs * 0.7 + latencyMs * 0.3;
        }
      } else {
        e.fail++; e.streak++;
        e.cooldownUntil = at + Math.min(maxCooldownMs,
          baseCooldownMs * 2 ** Math.min(e.streak - 1, 16));
      }
      return true;
    },
    snapshot(nodeId) {
      const e = entries.get(nodeId);
      if (!e) return null;
      if (staleAfterMs === null) { // default off: exact legacy shape
        return Object.freeze({ successes: e.ok, failures: e.fail,
          failureStreak: e.streak, ewmaLatencyMs: e.ewmaMs,
          cooldownUntil: e.cooldownUntil, lastAt: e.lastAt });
      }
      const stale = isStale(e, now());
      return Object.freeze({ successes: e.ok, failures: e.fail,
        failureStreak: stale ? 0 : e.streak,
        ewmaLatencyMs: stale ? null : e.ewmaMs,
        cooldownUntil: e.cooldownUntil, lastAt: e.lastAt, stale });
    },
    get size() { return entries.size; },
  });
}

/**
 * Rank relay candidates for a failover set.
 * candidates: [{announcement, introducedBy?}] -- announcement is a
 * signed peer announcement (shape/expiry checked here; signature is
 * the caller's/PeerBook's job, as in dialPeer).
 * Options: selfNodeId, health (createRelayHealth), now,
 * allowPrivateAddresses (loopback tests/operator LAN; default false),
 * limit (set size), maxPerSubnet, maxPerIntroducer, minDistinctSubnets,
 * seed (local tie-break entropy; default random per call).
 * Returns {selected: [{announcement, subnet, introducedBy, score}],
 * rejected: [{nodeId, reason}], distinctSubnets, diversityOk}.
 * diversityOk=false means the set could not meet minDistinctSubnets --
 * surfaced, never silently claimed; caller decides whether to proceed.
 */
export function selectRelays(candidates, options = {}) {
  const known = ['selfNodeId', 'health', 'now', 'allowPrivateAddresses',
    'limit', 'maxPerSubnet', 'maxPerIntroducer', 'minDistinctSubnets', 'seed',
    'authorizeRelay', 'revokedNodeIds'];
  if (!Array.isArray(candidates) || candidates.length > 4096 ||
      !options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) {
    throw new TypeError('Invalid relay selection input');
  }
  const { selfNodeId = null, health = null, now = Date.now(),
    allowPrivateAddresses = false } = options;
  if ((selfNodeId !== null && !NODE_ID.test(selfNodeId)) ||
      !Number.isSafeInteger(now) || typeof allowPrivateAddresses !== 'boolean' ||
      (health !== null && typeof health?.snapshot !== 'function')) {
    throw new TypeError('Invalid relay selection options');
  }
  const limit = boundedInt(options.limit ?? 4, 'limit', 1, 64);
  const maxPerSubnet = boundedInt(options.maxPerSubnet ?? 1, 'maxPerSubnet', 1, 64);
  const maxPerIntroducer = boundedInt(options.maxPerIntroducer ?? 2,
    'maxPerIntroducer', 1, 64);
  const minDistinctSubnets = boundedInt(options.minDistinctSubnets ?? 2,
    'minDistinctSubnets', 1, 64);
  const authorizeRelay = checkAuthorizer(options.authorizeRelay);
  const revoked = checkRevoked(options.revokedNodeIds);
  const seed = options.seed ?? randomBytes(16).toString('hex');
  if (typeof seed !== 'string' || seed.length < 8 || seed.length > 256) {
    throw new TypeError('Invalid relay selection seed');
  }

  const rejected = [];
  const byNode = new Map(); // nodeId -> freshest candidate
  for (const c of candidates) {
    const ann = c?.announcement;
    const nodeId = ann?.nodeId;
    if (!NODE_ID.test(nodeId ?? '') || !Number.isSafeInteger(ann.expiresAt) ||
        !Number.isSafeInteger(ann.issuedAt)) {
      rejected.push({ nodeId: typeof nodeId === 'string' ? nodeId : null,
        reason: 'invalid-announcement' });
      continue;
    }
    if (nodeId === selfNodeId) { rejected.push({ nodeId, reason: 'self' }); continue; }
    // Before expiry/host/cap accounting: not-admitted consumes no slot.
    if (revoked?.has(nodeId) || !admitted(authorizeRelay, nodeId)) {
      rejected.push({ nodeId, reason: 'not-admitted' }); continue;
    }
    if (ann.expiresAt <= now) { rejected.push({ nodeId, reason: 'expired' }); continue; }
    const addr = classifyHost(ann.host);
    if (!addr) { rejected.push({ nodeId, reason: 'host-not-ip-literal' }); continue; }
    if (addr.private && !allowPrivateAddresses) {
      rejected.push({ nodeId, reason: 'private-address' }); continue;
    }
    const introducedBy = NODE_ID.test(c.introducedBy ?? '') ? c.introducedBy : null;
    const prev = byNode.get(nodeId);
    if (prev) rejected.push({ nodeId, reason: 'duplicate' });
    if (!prev || ann.issuedAt > prev.announcement.issuedAt) {
      byNode.set(nodeId, { announcement: ann, subnet: addr.subnet, introducedBy });
    }
  }

  // Score: health first (cooldown sinks a relay below every healthy
  // one), then failure streak, then EWMA latency; seeded hash breaks
  // remaining ties unpredictably to anyone without the local seed.
  const scored = [...byNode.values()].map(c => {
    const h = health?.snapshot(c.announcement.nodeId) ?? null;
    const cooling = h !== null && h.cooldownUntil > now;
    const tie = createHash('sha256')
      .update(`${seed}:${c.announcement.nodeId}`).digest('hex');
    return { ...c, cooling, streak: h?.failureStreak ?? 0,
      latency: h?.ewmaLatencyMs ?? Number.POSITIVE_INFINITY, tie };
  }).sort((a, b) =>
    (a.cooling - b.cooling) || (a.streak - b.streak) ||
    (a.latency === b.latency ? 0 : a.latency < b.latency ? -1 : 1) ||
    (a.tie < b.tie ? -1 : 1));

  const selected = [];
  const perSubnet = new Map(); const perIntroducer = new Map();
  for (const c of scored) {
    if (selected.length >= limit) break;
    if ((perSubnet.get(c.subnet) ?? 0) >= maxPerSubnet) {
      rejected.push({ nodeId: c.announcement.nodeId, reason: 'subnet-cap' });
      continue;
    }
    if (c.introducedBy !== null &&
        (perIntroducer.get(c.introducedBy) ?? 0) >= maxPerIntroducer) {
      rejected.push({ nodeId: c.announcement.nodeId, reason: 'introducer-cap' });
      continue;
    }
    perSubnet.set(c.subnet, (perSubnet.get(c.subnet) ?? 0) + 1);
    if (c.introducedBy !== null) {
      perIntroducer.set(c.introducedBy, (perIntroducer.get(c.introducedBy) ?? 0) + 1);
    }
    selected.push(Object.freeze({ announcement: c.announcement,
      subnet: c.subnet, introducedBy: c.introducedBy,
      coolingDown: c.cooling }));
  }
  const distinctSubnets = perSubnet.size;
  return Object.freeze({
    selected: Object.freeze(selected),
    rejected: Object.freeze(rejected.map(r => Object.freeze(r))),
    distinctSubnets,
    diversityOk: distinctSubnets >= Math.min(minDistinctSubnets, limit),
  });
}

/**
 * Bounded sequential failover over a selected set: try each relay at
 * most once, in ranked order, recording health; first success wins.
 * `attempt(candidate)` resolves {ok:true,...} or {ok:false,reason};
 * a throw counts as a failure with its message as reason. Never
 * retries a relay within one call and never exceeds maxAttempts.
 */
export async function relayFailover(selection, { attempt, health = null,
    maxAttempts, authorizeRelay: authorizeOption = null,
    revokedNodeIds = null, now = () => Date.now() } = {}) {
  const authorizeRelay = checkAuthorizer(authorizeOption);
  const revoked = checkRevoked(revokedNodeIds);
  if (!selection || !Array.isArray(selection.selected) ||
      typeof attempt !== 'function' || typeof now !== 'function' ||
      (health !== null && typeof health?.record !== 'function')) {
    throw new TypeError('Invalid relay failover input');
  }
  const cap = boundedInt(maxAttempts ?? Math.max(1, selection.selected.length),
    'maxAttempts', 1, 64);
  const attempts = [];
  for (const candidate of selection.selected.slice(0, cap)) {
    const nodeId = candidate.announcement.nodeId;
    // Re-check at attempt time: revocation/tombstone after selection
    // (incl. landing in a live Set during a prior attempt) stops the dial.
    if (revoked?.has(nodeId) || !admitted(authorizeRelay, nodeId)) {
      attempts.push(Object.freeze({ nodeId, ok: false, reason: 'not-admitted' }));
      continue;
    }
    const started = now();
    let result;
    try { result = await attempt(candidate); }
    catch (error) { result = { ok: false, reason: error?.message ?? 'attempt-failed' }; }
    const latencyMs = Number.isSafeInteger(started) ? now() - started : undefined;
    // Tombstone landing during the attempt discards its win.
    if (revoked?.has(nodeId)) result = { ok: false, reason: 'not-admitted' };
    health?.record(nodeId, { ok: result?.ok === true, latencyMs });
    attempts.push(Object.freeze({ nodeId, ok: result?.ok === true,
      ...(result?.ok === true ? {} : { reason: result?.reason ?? 'refused' }) }));
    if (result?.ok === true) {
      return Object.freeze({ ok: true, relayNodeId: nodeId, result,
        attempts: Object.freeze(attempts),
        diversityOk: selection.diversityOk === true });
    }
  }
  return Object.freeze({ ok: false, reason: attempts.length
      ? 'all-relays-failed' : 'no-relay-candidates',
    attempts: Object.freeze(attempts),
    diversityOk: selection.diversityOk === true });
}
