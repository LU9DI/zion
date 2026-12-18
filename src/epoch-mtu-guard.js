
/**
 * EpochMtuGuard — opt-in, unwired, default off, no timers.
 *
 * Path-MTU / datagram-size guard for the epoch plane. Queued
 * guards bound how much (egress, fair-share, flow credit,
 * cwnd, pacing), in what order (priority lanes, sequence
 * allocator), whether a peer is trusted (revocation, circuit
 * breaker, path validation) and which epoch is accepted
 * (transition guard) — but nothing bounds the SIZE of one
 * datagram toward a peer. Two failure modes meet there:
 * sending epoch cells in datagrams above the path MTU invites
 * IP fragmentation (loss of one fragment loses the whole
 * cell, fragments are dropped by many middleboxes, and
 * reassembly is a memory-amplification surface), while a path
 * that silently drops large datagrams (MTU black hole: ICMP
 * packet-too-big filtered) wedges the session — small
 * heartbeats pass, every full-size cell vanishes, and loss
 * recovery retransmits the same oversized datagram forever.
 * This slice owns only that decision, DPLPMTUD-style
 * (RFC 8899 in spirit, no wire format): each peer starts at a
 * conservative baseMtuBytes (default 1200, the QUIC-safe
 * floor), larger sizes are admitted only as a bounded number
 * of explicit probe datagrams, a size becomes the peer's
 * current MTU only when the caller confirms a probe of that
 * size was acknowledged, and repeated loss of large (above
 * minMtuBytes) datagrams steps the current MTU down toward
 * minMtuBytes (default 576) without any ICMP signal. It sends
 * nothing, parses no wire frames, fragments nothing, and
 * starts no timers: probe construction, acknowledgement
 * tracking and loss attribution stay with the caller.
 *
 * Semantics:
 * - Disabled (default) never withholds: trySend() allows with
 *   reason 'disabled' and holds no state, so default behavior
 *   and wire are unchanged. State calls (register, beginProbe,
 *   confirmProbe, failProbe, expire, noteAcked, noteLost,
 *   notePathChange, unregister, abandon) throw while disabled,
 *   so no state accumulates behind the flag.
 * - Enabled: register(peerId, nowMs) pins currentMtuBytes =
 *   baseMtuBytes. trySend(peerId, bytes, nowMs) allows whole
 *   datagrams of bytes <= currentMtuBytes ('within-mtu') and
 *   denies larger ones whole ('exceeds-mtu', exact current
 *   MTU returned, nothing mutated) — the caller must split
 *   cells across datagrams itself; this guard never fragments.
 * - beginProbe(peerId, probeBytes, nowMs) opens at most one
 *   outstanding probe per peer, for probeBytes strictly above
 *   the current MTU and at most maxMtuBytes (default 9000),
 *   with an exclusive deadline (probeTtlMs, default 5000).
 *   Re-beginning while a probe is pending is refused unmutated
 *   (same or different size: a flap cannot reset the deadline
 *   or the probe-send budget). After any probe resolution
 *   (confirm, fail, expiry, black-hole cancellation) a
 *   probeCooldownMs (default 30000) must pass before the next
 *   probe, so probing cannot become a size-escalation loop.
 *   While a probe is outstanding, trySend admits datagrams
 *   above the current MTU up to probeBytes only as probes
 *   ('mtu-probe'), at most maxProbeSends (default 3) of them;
 *   further oversized sends are denied ('probe-send-budget').
 * - confirmProbe(peerId, probeSeq, nowMs) is the caller's
 *   assertion that a probe datagram of probeBytes was
 *   acknowledged before its deadline; it promotes probeBytes
 *   to the current MTU and clears the large-loss streak.
 *   Mismatched, absent or expired confirmation throws
 *   unmutated (an expired probe is expired and counted, never
 *   promoted). failProbe() is the explicit counted discard;
 *   expire() is the timer-free poll (expiry also applies
 *   lazily on every peer call, counted exactly once).
 * - Black-hole step-down: noteLost() of a datagram larger
 *   than minMtuBytes and at most the current MTU increments a
 *   consecutive-large-loss streak; noteAcked() of such a
 *   datagram resets it (acks/losses of small datagrams prove
 *   nothing about large-datagram delivery and touch no
 *   streak). At blackholeLossThreshold (default 3) consecutive
 *   large losses the current MTU steps down to
 *   max(minMtuBytes, floor(3/4 * currentMtuBytes)), the streak
 *   resets, and any outstanding probe is cancelled (counted,
 *   cooldown applies) — the path is suspect at every size
 *   above the new MTU. The guard never goes below
 *   minMtuBytes: once there, no admitted datagram is larger
 *   than the floor, so no further streak can build.
 *   noteLost() above the current MTU throws unmutated (such a
 *   datagram should never have been sent), except a
 *   probe-sized loss, which is counted as 'probe-loss' for
 *   the caller to resolve via failProbe/expire — it does not
 *   feed the black-hole streak, so one failed probe cannot
 *   also shrink a proven MTU.
 * - notePathChange(peerId, nowMs) is the caller's assertion
 *   that the validated path changed (pairs with the queued
 *   path-validation guard's promotion): current MTU resets to
 *   baseMtuBytes, any probe is cancelled (counted), the
 *   large-loss streak clears. The probe cooldown is NOT
 *   cleared, so path flapping cannot mint fresh probes.
 * - Bounds fail closed: peer table maxPeers (default 256)
 *   with no eviction, per-call bytes bounded by
 *   maxDatagramBytes (default 65536), unknown peer throws
 *   creating nothing, duplicate register throws, per-peer
 *   clock regression throws unmutated, probe deadline
 *   overflow throws unmutated, invalid option relationships
 *   (minMtuBytes <= baseMtuBytes <= maxMtuBytes) throw at
 *   construction.
 * - unregister() throws while a probe is pending (the probe
 *   decision must not silently vanish); abandon() is the
 *   explicit, counted discard.
 * - snapshot() counts only — no peer IDs. MTU distribution is
 *   reported as peer counts at min / at base / above base.
 *
 * Caller contract: register at handshake; ask trySend before
 * emitting each datagram and split cells to fit the returned
 * currentMtuBytes; to grow, beginProbe, send the probe only
 * if trySend admits it as 'mtu-probe', confirmProbe only on
 * an acknowledgement bound to that probe datagram; report
 * ack/loss per datagram size honestly; notePathChange only
 * after the new path is validated. This guard is permission
 * about datagram SIZE, never about volume: every other queued
 * guard still bounds the send.
 *
 * Non-claims: not path discovery, ICMP handling,
 * fragmentation/reassembly, congestion/flow control, a
 * sender, timer, or wire format; not persistence (restart
 * forgets learned MTUs, fail-closed to baseMtuBytes). Loss
 * attribution is the caller's: congestion loss misreported
 * as large-datagram loss shrinks the MTU (safe, slower),
 * never grows it. No WAN/NAT/public-network claim; local
 * evidence only, the external 72h canary remains a separate
 * gate.
 */

const DEFAULT_MAX_PEERS = 256;
const DEFAULT_BASE_MTU_BYTES = 1200;
const DEFAULT_MIN_MTU_BYTES = 576;
const DEFAULT_MAX_MTU_BYTES = 9000;
const DEFAULT_PROBE_TTL_MS = 5000;
const DEFAULT_PROBE_COOLDOWN_MS = 30000;
const DEFAULT_MAX_PROBE_SENDS = 3;
const DEFAULT_BLACKHOLE_LOSS_THRESHOLD = 3;
const DEFAULT_MAX_DATAGRAM_BYTES = 65536;
const MAX_ID_LENGTH = 128;

function validateId(name, value) {
  if (typeof value !== 'string' || value.length === 0 ||
      value.length > MAX_ID_LENGTH) {
    throw new TypeError(name + ' must be a non-empty string <= 128 chars');
  }
}

function validateInt(name, value, min, max) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new TypeError(
      name + ' must be a safe integer in [' + min + ', ' + max + ']');
  }
}

function validateNow(nowMs) {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new TypeError('nowMs must be a non-negative safe integer');
  }
}

class EpochMtuGuard {
  constructor(options) {
    const opts = options || {};
    if (typeof opts !== 'object' || Array.isArray(opts)) {
      throw new TypeError('options must be an object');
    }
    this.enabled = opts.enabled === undefined ? false : opts.enabled;
    if (typeof this.enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    const pick = (name, fallback) =>
      opts[name] === undefined ? fallback : opts[name];
    this.maxPeers = pick('maxPeers', DEFAULT_MAX_PEERS);
    this.baseMtuBytes = pick('baseMtuBytes', DEFAULT_BASE_MTU_BYTES);
    this.minMtuBytes = pick('minMtuBytes', DEFAULT_MIN_MTU_BYTES);
    this.maxMtuBytes = pick('maxMtuBytes', DEFAULT_MAX_MTU_BYTES);
    this.probeTtlMs = pick('probeTtlMs', DEFAULT_PROBE_TTL_MS);
    this.probeCooldownMs = pick('probeCooldownMs',
      DEFAULT_PROBE_COOLDOWN_MS);
    this.maxProbeSends = pick('maxProbeSends', DEFAULT_MAX_PROBE_SENDS);
    this.blackholeLossThreshold = pick('blackholeLossThreshold',
      DEFAULT_BLACKHOLE_LOSS_THRESHOLD);
    this.maxDatagramBytes = pick('maxDatagramBytes',
      DEFAULT_MAX_DATAGRAM_BYTES);
    validateInt('maxPeers', this.maxPeers, 1, 65536);
    validateInt('minMtuBytes', this.minMtuBytes, 256, 65535);
    validateInt('baseMtuBytes', this.baseMtuBytes, 256, 65535);
    validateInt('maxMtuBytes', this.maxMtuBytes, 256, 65535);
    if (!(this.minMtuBytes <= this.baseMtuBytes &&
          this.baseMtuBytes <= this.maxMtuBytes)) {
      throw new TypeError(
        'require minMtuBytes <= baseMtuBytes <= maxMtuBytes');
    }
    validateInt('probeTtlMs', this.probeTtlMs, 1, 3600000);
    validateInt('probeCooldownMs', this.probeCooldownMs, 0, 3600000);
    validateInt('maxProbeSends', this.maxProbeSends, 1, 64);
    validateInt('blackholeLossThreshold',
      this.blackholeLossThreshold, 1, 1024);
    validateInt('maxDatagramBytes', this.maxDatagramBytes,
      this.maxMtuBytes, 1048576);
    this.peers = new Map();
    this.counters = {
      registered: 0, sendsWithinMtu: 0, probeSends: 0,
      deniedExceedsMtu: 0, deniedProbeSendBudget: 0, deniedBytes: 0,
      probesStarted: 0, probesConfirmed: 0, probesFailed: 0,
      probesExpired: 0, probesRefusedPending: 0,
      probesRefusedCooldown: 0, probesRefusedNotAboveCurrent: 0,
      probesCancelledBlackhole: 0, probesCancelledPathChange: 0,
      largeAcked: 0, smallAcked: 0, largeLost: 0, smallLost: 0,
      probeLost: 0, blackholeStepdowns: 0,
      pathResets: 0, abandoned: 0, unregistered: 0,
    };
  }

  _requireEnabled(op) {
    if (!this.enabled) {
      throw new Error('EpochMtuGuard disabled: ' + op);
    }
  }

  _peer(peerId, nowMs) {
    validateId('peerId', peerId);
    validateNow(nowMs);
    const peer = this.peers.get(peerId);
    if (!peer) throw new Error('unknown peer');
    if (nowMs < peer.lastNowMs) {
      throw new Error('clock regression');
    }
    return peer;
  }

  // Expire a due probe exactly once. Returns true if expired.
  _expireIfDue(peer, nowMs) {
    if (peer.probe && nowMs >= peer.probe.deadlineMs) {
      peer.probe = null;
      peer.lastProbeResolvedMs = nowMs;
      this.counters.probesExpired += 1;
      return true;
    }
    return false;
  }

  _cooldownRemainingMs(peer, nowMs) {
    if (peer.lastProbeResolvedMs === null) return 0;
    const until = peer.lastProbeResolvedMs + this.probeCooldownMs;
    // until may overflow only if resolved near MAX_SAFE_INTEGER;
    // then the cooldown is effectively unbounded, never negative.
    if (!Number.isSafeInteger(until)) return this.probeCooldownMs;
    return Math.max(0, until - nowMs);
  }

  register(peerId, nowMs) {
    this._requireEnabled('register');
    validateId('peerId', peerId);
    validateNow(nowMs);
    if (this.peers.has(peerId)) throw new Error('peer already registered');
    if (this.peers.size >= this.maxPeers) {
      throw new Error('peer table full');
    }
    this.peers.set(peerId, {
      currentMtuBytes: this.baseMtuBytes, probe: null,
      nextProbeSeq: 1, lastProbeResolvedMs: null,
      consecutiveLargeLosses: 0, lastNowMs: nowMs,
    });
    this.counters.registered += 1;
    return { registered: true, currentMtuBytes: this.baseMtuBytes };
  }

  trySend(peerId, bytes, nowMs) {
    if (!this.enabled) {
      return { allowed: true, reason: 'disabled',
        currentMtuBytes: null };
    }
    validateInt('bytes', bytes, 1, this.maxDatagramBytes);
    const peer = this._peer(peerId, nowMs);
    const expired = this._expireIfDue(peer, nowMs);
    peer.lastNowMs = nowMs;
    if (bytes <= peer.currentMtuBytes) {
      this.counters.sendsWithinMtu += 1;
      return { allowed: true, reason: 'within-mtu', expired,
        currentMtuBytes: peer.currentMtuBytes };
    }
    if (peer.probe && bytes <= peer.probe.bytes) {
      if (peer.probe.sends >= this.maxProbeSends) {
        this.counters.deniedProbeSendBudget += 1;
        this.counters.deniedBytes += bytes;
        return { allowed: false, reason: 'probe-send-budget', expired,
          currentMtuBytes: peer.currentMtuBytes,
          probeBytes: peer.probe.bytes };
      }
      peer.probe.sends += 1;
      this.counters.probeSends += 1;
      return { allowed: true, reason: 'mtu-probe', expired,
        currentMtuBytes: peer.currentMtuBytes,
        probeBytes: peer.probe.bytes,
        probeSendsRemaining: this.maxProbeSends - peer.probe.sends };
    }
    this.counters.deniedExceedsMtu += 1;
    this.counters.deniedBytes += bytes;
    return { allowed: false, reason: 'exceeds-mtu', expired,
      currentMtuBytes: peer.currentMtuBytes };
  }

  beginProbe(peerId, probeBytes, nowMs) {
    this._requireEnabled('beginProbe');
    validateInt('probeBytes', probeBytes, 1, this.maxMtuBytes);
    const peer = this._peer(peerId, nowMs);
    if (!Number.isSafeInteger(nowMs + this.probeTtlMs)) {
      throw new Error('probe deadline overflow');
    }
    const expired = this._expireIfDue(peer, nowMs);
    peer.lastNowMs = nowMs;
    if (peer.probe) {
      this.counters.probesRefusedPending += 1;
      return { started: false, reason: 'probe-pending', expired,
        currentMtuBytes: peer.currentMtuBytes,
        probeBytes: peer.probe.bytes,
        deadlineMs: peer.probe.deadlineMs };
    }
    if (probeBytes <= peer.currentMtuBytes) {
      this.counters.probesRefusedNotAboveCurrent += 1;
      return { started: false, reason: 'not-above-current', expired,
        currentMtuBytes: peer.currentMtuBytes };
    }
    const cooldown = this._cooldownRemainingMs(peer, nowMs);
    if (cooldown > 0) {
      this.counters.probesRefusedCooldown += 1;
      return { started: false, reason: 'probe-cooldown', expired,
        currentMtuBytes: peer.currentMtuBytes,
        retryAfterMs: cooldown };
    }
    const probeSeq = peer.nextProbeSeq;
    peer.nextProbeSeq += 1;
    peer.probe = {
      seq: probeSeq, bytes: probeBytes, sends: 0,
      startedMs: nowMs, deadlineMs: nowMs + this.probeTtlMs,
    };
    this.counters.probesStarted += 1;
    return { started: true, reason: 'probe-started', expired,
      probeSeq, probeBytes, deadlineMs: peer.probe.deadlineMs,
      currentMtuBytes: peer.currentMtuBytes };
  }

  confirmProbe(peerId, probeSeq, nowMs) {
    this._requireEnabled('confirmProbe');
    validateInt('probeSeq', probeSeq, 1, Number.MAX_SAFE_INTEGER);
    const peer = this._peer(peerId, nowMs);
    const expired = this._expireIfDue(peer, nowMs);
    if (!peer.probe || peer.probe.seq !== probeSeq) {
      throw new Error(expired
        ? 'probe expired before confirmation' : 'no such probe');
    }
    peer.currentMtuBytes = peer.probe.bytes;
    peer.probe = null;
    peer.consecutiveLargeLosses = 0;
    peer.lastProbeResolvedMs = nowMs;
    peer.lastNowMs = nowMs;
    this.counters.probesConfirmed += 1;
    return { confirmed: true, reason: 'mtu-promoted',
      currentMtuBytes: peer.currentMtuBytes };
  }

  failProbe(peerId, probeSeq, nowMs) {
    this._requireEnabled('failProbe');
    validateInt('probeSeq', probeSeq, 1, Number.MAX_SAFE_INTEGER);
    const peer = this._peer(peerId, nowMs);
    this._expireIfDue(peer, nowMs);
    if (!peer.probe || peer.probe.seq !== probeSeq) {
      throw new Error('no such probe');
    }
    peer.probe = null;
    peer.lastProbeResolvedMs = nowMs;
    peer.lastNowMs = nowMs;
    this.counters.probesFailed += 1;
    return { failed: true, reason: 'probe-discarded',
      currentMtuBytes: peer.currentMtuBytes };
  }

  expire(peerId, nowMs) {
    this._requireEnabled('expire');
    const peer = this._peer(peerId, nowMs);
    const expired = this._expireIfDue(peer, nowMs);
    peer.lastNowMs = nowMs;
    return { expired, probePending: peer.probe !== null,
      currentMtuBytes: peer.currentMtuBytes };
  }

  noteAcked(peerId, bytes, nowMs) {
    this._requireEnabled('noteAcked');
    validateInt('bytes', bytes, 1, this.maxDatagramBytes);
    const peer = this._peer(peerId, nowMs);
    const expired = this._expireIfDue(peer, nowMs);
    if (bytes > peer.currentMtuBytes &&
        !(peer.probe && bytes <= peer.probe.bytes)) {
      throw new Error('acked datagram above current mtu');
    }
    peer.lastNowMs = nowMs;
    if (bytes > this.minMtuBytes) {
      peer.consecutiveLargeLosses = 0;
      this.counters.largeAcked += 1;
      return { reason: 'large-acked', expired,
        consecutiveLargeLosses: 0,
        currentMtuBytes: peer.currentMtuBytes };
    }
    this.counters.smallAcked += 1;
    return { reason: 'small-acked', expired,
      consecutiveLargeLosses: peer.consecutiveLargeLosses,
      currentMtuBytes: peer.currentMtuBytes };
  }

  noteLost(peerId, bytes, nowMs) {
    this._requireEnabled('noteLost');
    validateInt('bytes', bytes, 1, this.maxDatagramBytes);
    const peer = this._peer(peerId, nowMs);
    const expired = this._expireIfDue(peer, nowMs);
    if (bytes > peer.currentMtuBytes) {
      if (peer.probe && bytes <= peer.probe.bytes) {
        peer.lastNowMs = nowMs;
        this.counters.probeLost += 1;
        return { reason: 'probe-loss', expired, steppedDown: false,
          consecutiveLargeLosses: peer.consecutiveLargeLosses,
          currentMtuBytes: peer.currentMtuBytes };
      }
      throw new Error('lost datagram above current mtu');
    }
    peer.lastNowMs = nowMs;
    if (bytes <= this.minMtuBytes) {
      this.counters.smallLost += 1;
      return { reason: 'small-lost', expired, steppedDown: false,
        consecutiveLargeLosses: peer.consecutiveLargeLosses,
        currentMtuBytes: peer.currentMtuBytes };
    }
    this.counters.largeLost += 1;
    peer.consecutiveLargeLosses += 1;
    if (peer.consecutiveLargeLosses < this.blackholeLossThreshold) {
      return { reason: 'large-lost', expired, steppedDown: false,
        consecutiveLargeLosses: peer.consecutiveLargeLosses,
        currentMtuBytes: peer.currentMtuBytes };
    }
    peer.consecutiveLargeLosses = 0;
    if (peer.probe) {
      peer.probe = null;
      peer.lastProbeResolvedMs = nowMs;
      this.counters.probesCancelledBlackhole += 1;
    }
    peer.currentMtuBytes = Math.max(this.minMtuBytes,
      Math.floor(peer.currentMtuBytes * 3 / 4));
    this.counters.blackholeStepdowns += 1;
    return { reason: 'blackhole-stepdown', expired, steppedDown: true,
      consecutiveLargeLosses: 0,
      currentMtuBytes: peer.currentMtuBytes };
  }

  notePathChange(peerId, nowMs) {
    this._requireEnabled('notePathChange');
    const peer = this._peer(peerId, nowMs);
    this._expireIfDue(peer, nowMs);
    const changed = peer.currentMtuBytes !== this.baseMtuBytes ||
      peer.probe !== null || peer.consecutiveLargeLosses !== 0;
    if (peer.probe) {
      peer.probe = null;
      peer.lastProbeResolvedMs = nowMs;
      this.counters.probesCancelledPathChange += 1;
    }
    peer.currentMtuBytes = this.baseMtuBytes;
    peer.consecutiveLargeLosses = 0;
    peer.lastNowMs = nowMs;
    this.counters.pathResets += 1;
    return { reset: true, changed,
      currentMtuBytes: peer.currentMtuBytes,
      probeCooldownRemainingMs: this._cooldownRemainingMs(peer, nowMs) };
  }

  status(peerId, nowMs) {
    if (!this.enabled) {
      return { state: 'disabled', currentMtuBytes: null };
    }
    const peer = this._peer(peerId, nowMs);
    // Read-only apart from lazy expiry accounting.
    const expired = this._expireIfDue(peer, nowMs);
    peer.lastNowMs = nowMs;
    return {
      state: peer.probe ? 'probe-pending' : 'settled', expired,
      currentMtuBytes: peer.currentMtuBytes,
      probeBytes: peer.probe ? peer.probe.bytes : null,
      probeDeadlineMs: peer.probe ? peer.probe.deadlineMs : null,
      probeSendsRemaining: peer.probe
        ? this.maxProbeSends - peer.probe.sends : null,
      consecutiveLargeLosses: peer.consecutiveLargeLosses,
      probeCooldownRemainingMs: this._cooldownRemainingMs(peer, nowMs),
    };
  }

  unregister(peerId) {
    this._requireEnabled('unregister');
    validateId('peerId', peerId);
    const peer = this.peers.get(peerId);
    if (!peer) throw new Error('unknown peer');
    if (peer.probe) {
      throw new Error('probe pending; confirm, fail, or abandon');
    }
    this.peers.delete(peerId);
    this.counters.unregistered += 1;
    return { unregistered: true };
  }

  abandon(peerId) {
    this._requireEnabled('abandon');
    validateId('peerId', peerId);
    if (!this.peers.delete(peerId)) throw new Error('unknown peer');
    this.counters.abandoned += 1;
    return { abandoned: true };
  }

  snapshot() {
    let peersAtMin = 0;
    let peersAtBase = 0;
    let peersAboveBase = 0;
    let peersBelowBase = 0;
    let peersWithProbe = 0;
    for (const peer of this.peers.values()) {
      if (peer.currentMtuBytes <= this.minMtuBytes) peersAtMin += 1;
      if (peer.currentMtuBytes === this.baseMtuBytes) peersAtBase += 1;
      if (peer.currentMtuBytes > this.baseMtuBytes) peersAboveBase += 1;
      if (peer.currentMtuBytes < this.baseMtuBytes) peersBelowBase += 1;
      if (peer.probe) peersWithProbe += 1;
    }
    return {
      enabled: this.enabled,
      peers: this.peers.size,
      peersAtMin, peersAtBase, peersAboveBase, peersBelowBase,
      peersWithProbe,
      ...this.counters,
    };
  }
}

export { EpochMtuGuard };
