
/**
 * EpochTicketAgeGuard — opt-in, unwired, default off.
 *
 * PSK ticket-age freshness discipline for the epoch plane, in
 * the spirit of RFC 8446 sections 4.2.11.2 and 8.2. Queued
 * neighbours own adjacent layers — the single-use session
 * ticket table with its own TTL and epoch binding (night39),
 * the early-data send window and its replay-safe flag
 * (night57), the PSK binder (night83) — but none owns the
 * ticket-age arithmetic itself: the client reports an
 * obfuscated ticket age (claimed age in ms plus a per-ticket
 * age-add value, modulo 2^32), and the server, which knows
 * when it issued the ticket, checks the de-obfuscated claim
 * against its own observed elapsed time. That freshness check
 * is the anti-replay gate for early data: a replayed hello
 * carries a stale claimed age, so early data may only be
 * accepted when claim and observation agree within a small
 * tolerance, while the PSK itself may still be usable for a
 * full (1-RTT) handshake when they do not. Without that
 * owner, wiring can be talked into accepting early data from
 * a replayed hello, honouring a ticket past its advertised
 * lifetime, or misreading the modulo-2^32 wrap as a young
 * ticket.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so default/wire behavior is unchanged):
 * - No timers, no RNG, no clock. One instance per resumption
 *   attempt. The caller reports, in wire order:
 *   noteTicketIssued({ticketLifetimeMs, ticketAgeAdd}),
 *   noteClientHello({obfuscatedTicketAge, serverElapsedMs,
 *   earlyDataOffered}), and
 *   noteEarlyDataDecision({accepted}).
 * - The advertised lifetime must be positive and at most
 *   maxTicketLifetimeMs (default 604800000 ms = 7 days, the
 *   RFC 8446 cap). ticketAgeAdd and obfuscatedTicketAge are
 *   uint32 shape values; their contents are never exposed.
 * - Claimed age is (obfuscatedTicketAge - ticketAgeAdd)
 *   modulo 2^32. A claim at or past the lifetime is denied
 *   (ticket-age-exceeds-lifetime), as is a server-observed
 *   elapsed time at or past the lifetime
 *   (ticket-expired-server-side): neither side gets to revive
 *   an expired ticket, and the wrap cannot launder an old
 *   ticket into a young claim because the lifetime cap is far
 *   below 2^32 ms.
 * - Freshness: |claimed - serverElapsedMs| <=
 *   freshnessToleranceMs (default 10000, the RFC 8446
 *   section 8.2 tolerance). A non-fresh hello is still
 *   admitted (the PSK may serve a full handshake) but is
 *   flagged not fresh, and early data offered with it can
 *   never be accepted afterwards.
 * - Early data acceptance is admitted only when it was
 *   offered and the hello was fresh; rejection is always
 *   admissible after the hello. Each event is noted at most
 *   once and in order; denials are fail-closed and unmutated
 *   (only the denials counter moves), checked in a fixed
 *   order (see code). Inputs are exact-keys validated;
 *   invalid shape/type (caller bug) throws unmutated, even
 *   when disabled. reset() restores the initial state
 *   (throws when disabled). snapshot() exposes counts/flags
 *   only — never age-add, obfuscated or claimed ages.
 *
 * Caller contract: report the issued lifetime/age-add, the
 * received obfuscated age, the honestly observed elapsed
 * time since issuance and the early-data decision, in wire
 * order; abort on denial and reject early data whenever the
 * snapshot says the hello was not fresh. The guard parses no
 * wire, decrypts no ticket and verifies no binder; fictional
 * reports give a fictional verdict.
 *
 * Non-claims: not the ticket table or single-use consumption
 * (night39), not the early-data window/budget (night57), not
 * binder verification (night83), not a complete anti-replay
 * system (single-use tickets / hello recording remain the
 * caller's other layers), no WAN/NAT claim (evidence is
 * local/synthetic until the external 72h canary gate, which
 * stays Lucas's call).
 */

const UINT32_MAX = 0xffffffff;
const MAX_LIFETIME_HARD_MS = 604800000; // 7 days, RFC 8446 cap
const MAX_TOLERANCE_HARD_MS = 3600000;

function exactKeys(obj, keys, what) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new TypeError(`${what} must be a plain object`);
  }
  const got = Object.keys(obj).sort();
  const want = [...keys].sort();
  if (got.length !== want.length || got.some((k, i) => k !== want[i])) {
    throw new TypeError(`${what} must have exactly the keys: ${want.join(', ')}`);
  }
}

function checkUint32(value, name) {
  if (!Number.isInteger(value) || value < 0 || value > UINT32_MAX) {
    throw new TypeError(`${name} must be an integer in 0..${UINT32_MAX}`);
  }
}

class EpochTicketAgeGuard {
  constructor(config = {}) {
    if (config === null || typeof config !== 'object' || Array.isArray(config)) {
      throw new TypeError('config must be a plain object');
    }
    exactKeys(
      {
        enabled: false,
        maxTicketLifetimeMs: MAX_LIFETIME_HARD_MS,
        freshnessToleranceMs: 10000,
        ...config,
      },
      ['enabled', 'maxTicketLifetimeMs', 'freshnessToleranceMs'],
      'config',
    );
    const {
      enabled = false,
      maxTicketLifetimeMs = MAX_LIFETIME_HARD_MS,
      freshnessToleranceMs = 10000,
    } = config;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    if (
      !Number.isInteger(maxTicketLifetimeMs) ||
      maxTicketLifetimeMs < 1 ||
      maxTicketLifetimeMs > MAX_LIFETIME_HARD_MS
    ) {
      throw new TypeError(
        `maxTicketLifetimeMs must be an integer in 1..${MAX_LIFETIME_HARD_MS}`,
      );
    }
    if (
      !Number.isInteger(freshnessToleranceMs) ||
      freshnessToleranceMs < 0 ||
      freshnessToleranceMs > MAX_TOLERANCE_HARD_MS
    ) {
      throw new TypeError(
        `freshnessToleranceMs must be an integer in 0..${MAX_TOLERANCE_HARD_MS}`,
      );
    }
    this.enabled = enabled;
    this.maxTicketLifetimeMs = maxTicketLifetimeMs;
    this.freshnessToleranceMs = freshnessToleranceMs;
    this.resetState();
  }

  resetState() {
    this.ticket = null; // {ticketLifetimeMs, ticketAgeAdd}
    this.clientHelloSeen = false;
    this.earlyDataOffered = false;
    this.fresh = false;
    this.decisionSeen = false;
    this.earlyDataAccepted = false;
    this.admitted = 0;
    this.denied = 0;
  }

  reset() {
    if (!this.enabled) throw new Error('reset() on a disabled guard');
    this.resetState();
  }

  admit() {
    this.admitted += 1;
    return { admitted: true, reason: null };
  }

  deny(reason) {
    this.denied += 1;
    return { admitted: false, reason };
  }

  noteTicketIssued(input) {
    exactKeys(input, ['ticketLifetimeMs', 'ticketAgeAdd'], 'noteTicketIssued input');
    if (
      !Number.isInteger(input.ticketLifetimeMs) ||
      input.ticketLifetimeMs < 0 ||
      input.ticketLifetimeMs > UINT32_MAX
    ) {
      throw new TypeError(`ticketLifetimeMs must be an integer in 0..${UINT32_MAX}`);
    }
    checkUint32(input.ticketAgeAdd, 'ticketAgeAdd');
    if (!this.enabled) return { admitted: true, reason: null };
    if (this.ticket !== null) return this.deny('duplicate-ticket-issued');
    if (input.ticketLifetimeMs === 0) return this.deny('ticket-lifetime-zero');
    if (input.ticketLifetimeMs > this.maxTicketLifetimeMs) {
      return this.deny('ticket-lifetime-exceeds-max');
    }
    this.ticket = {
      ticketLifetimeMs: input.ticketLifetimeMs,
      ticketAgeAdd: input.ticketAgeAdd,
    };
    return this.admit();
  }

  noteClientHello(input) {
    exactKeys(
      input,
      ['obfuscatedTicketAge', 'serverElapsedMs', 'earlyDataOffered'],
      'noteClientHello input',
    );
    checkUint32(input.obfuscatedTicketAge, 'obfuscatedTicketAge');
    checkUint32(input.serverElapsedMs, 'serverElapsedMs');
    if (typeof input.earlyDataOffered !== 'boolean') {
      throw new TypeError('earlyDataOffered must be a boolean');
    }
    if (!this.enabled) return { admitted: true, reason: null };
    if (this.ticket === null) return this.deny('client-hello-before-ticket-issued');
    if (this.clientHelloSeen) return this.deny('duplicate-client-hello');
    const claimedAgeMs =
      (input.obfuscatedTicketAge - this.ticket.ticketAgeAdd) >>> 0;
    if (claimedAgeMs >= this.ticket.ticketLifetimeMs) {
      return this.deny('ticket-age-exceeds-lifetime');
    }
    if (input.serverElapsedMs >= this.ticket.ticketLifetimeMs) {
      return this.deny('ticket-expired-server-side');
    }
    this.clientHelloSeen = true;
    this.earlyDataOffered = input.earlyDataOffered;
    this.fresh =
      Math.abs(claimedAgeMs - input.serverElapsedMs) <= this.freshnessToleranceMs;
    return this.admit();
  }

  noteEarlyDataDecision(input) {
    exactKeys(input, ['accepted'], 'noteEarlyDataDecision input');
    if (typeof input.accepted !== 'boolean') {
      throw new TypeError('accepted must be a boolean');
    }
    if (!this.enabled) return { admitted: true, reason: null };
    if (!this.clientHelloSeen) {
      return this.deny('early-data-decision-before-client-hello');
    }
    if (this.decisionSeen) return this.deny('duplicate-early-data-decision');
    if (input.accepted && !this.earlyDataOffered) {
      return this.deny('early-data-accepted-without-offer');
    }
    if (input.accepted && !this.fresh) {
      return this.deny('early-data-accepted-when-not-fresh');
    }
    this.decisionSeen = true;
    this.earlyDataAccepted = input.accepted;
    return this.admit();
  }

  snapshot() {
    return {
      enabled: this.enabled,
      admitted: this.admitted,
      denied: this.denied,
      ticketIssued: this.ticket !== null,
      clientHelloSeen: this.clientHelloSeen,
      earlyDataOffered: this.earlyDataOffered,
      fresh: this.clientHelloSeen && this.fresh,
      decisionSeen: this.decisionSeen,
      earlyDataAccepted: this.decisionSeen && this.earlyDataAccepted,
    };
  }
}

export { EpochTicketAgeGuard };
