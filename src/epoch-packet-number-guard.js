
/**
 * EpochPacketNumberGuard — opt-in, unwired, default off, no timers.
 *
 * Truncated packet-number encode/decode for one epoch-plane
 * connection (QUIC RFC 9000 section 17.1 and Appendix A spirit):
 * the wire carries only the low 1-4 bytes of a packet number and
 * the receiver reconstructs the full number from the largest one
 * it has already received. The queued guards do not own this:
 * the sequence allocator (night22) hands out sender sequence
 * numbers, the duplicate suppressor (night21) owns the receive
 * replay window over full sequence numbers, and the SACK builder
 * owns acknowledgement ranges — none chooses a truncation length
 * that stays unambiguous, none reconstructs a full number from
 * truncated bytes, and none stops a buggy/hostile peer's bytes
 * from dragging the reconstruction window far forward (after
 * which every honest packet decodes into the wrong epoch of the
 * number space) or far backward. Without that owner, shaped
 * cells either waste bytes on full numbers or risk silent
 * mis-decode.
 *
 * This guard is that codec state and nothing else: it stores no
 * payload and no peer identity, parses no wire framing (the
 * caller extracts the truncated value and its length), sends
 * nothing and schedules nothing — no timers, no clock. One
 * instance per connection (encode and decode state are separate
 * fields of the same connection). Internal arithmetic is BigInt
 * so reconstruction is exact up to Number.MAX_SAFE_INTEGER.
 *
 * Semantics:
 * - Disabled (default) holds no state: every method returns
 *   status 'disabled' and accounts nothing, so default behavior
 *   and wire are unchanged. reset() throws.
 * - tryEncode(fullPacketNumber, largestAcked): chooses the
 *   smallest length in 1..4 bytes whose range is more than twice
 *   the unacked span (fullPacketNumber - largestAcked), the
 *   RFC 9000 section 17.1 rule that keeps reconstruction
 *   unambiguous at a receiver that has only seen up to
 *   largestAcked. Returns {truncated, lengthBytes}. Denied
 *   unmutated (only the denied counter moves) when:
 *   'encode-not-monotonic' (fullPacketNumber <= last encoded —
 *   a number is never encoded twice or regressed, even if the
 *   caller bypassed the allocator), 'not-ahead-of-acked'
 *   (fullPacketNumber <= largestAcked), or
 *   'unacked-window-too-large' (even 4 bytes cannot cover twice
 *   the span; caller must wait for acknowledgements). Denial
 *   order is exactly that list.
 * - tryDecode(truncated, lengthBytes): reconstructs the full
 *   number nearest the expected next number (largestReceived+1)
 *   per RFC 9000 Appendix A.3: the candidate in the half-open
 *   window (expected - window/2, expected + window/2], where
 *   window = 256^lengthBytes, adjusted by one window when the
 *   raw candidate falls outside it and the adjustment stays
 *   within [0, maxPacketNumber]. Denied unmutated when the
 *   candidate exceeds maxPacketNumber
 *   ('packet-number-overflow', the number space never wraps),
 *   lands more than maxForwardGap (default 1048576) ahead of
 *   expected ('forward-gap-too-large' — one packet may not drag
 *   the window), or lands more than maxBackwardGap (default
 *   1048576) behind largestReceived ('backward-gap-too-large').
 *   Denial order is exactly that list. On acceptance the largest
 *   received advances only if the candidate is greater; an equal
 *   or older candidate is accepted as reordered/duplicate
 *   (advanced:false) and never moves the window backward —
 *   duplicate suppression itself stays night21's job.
 * - initialLargestReceived (default -1, meaning none) seeds the
 *   decode window for a connection joined mid-stream; with the
 *   default, the first packet must reconstruct near 0.
 * - maxPacketNumber defaults to 2^32-1, matching the epoch
 *   sequence space; it may be raised up to
 *   Number.MAX_SAFE_INTEGER.
 * - reset() restores initialLargestReceived, forgets the last
 *   encoded number and clears counters; reuse is for a new
 *   connection/epoch only (documented).
 * - Invalid input (types, ranges, unknown option fields) throws,
 *   mutating nothing. snapshot() is counts/flags/config only:
 *   no packet-number values, no identity.
 *
 * Non-claims: decides only — stores no payload, parses no wire,
 * sends nothing itself, no timers, and no WAN/NAT/public-network
 * claim. It cannot detect a packet so old that its truncated
 * bytes alias into the current window (inherent to truncation;
 * the duplicate suppressor and authentication stay the caller's
 * job), nor verify the caller extracted the bytes honestly.
 * Whether maxForwardGap/maxBackwardGap fit real peers is a
 * canary question; the external 72h canary remains Lucas's gate
 * (hosts/cost/CA/genesis/TTL). Unwired and off by default, this
 * changes no default behavior.
 */

const DEFAULT_MAX_PACKET_NUMBER = 4294967295; // 2^32 - 1
const DEFAULT_MAX_FORWARD_GAP = 1048576;
const DEFAULT_MAX_BACKWARD_GAP = 1048576;
const MAX_GAP_CAP = 2147483647; // 2^31 - 1
const KNOWN_OPTIONS = new Set([
  'enabled',
  'maxPacketNumber',
  'maxForwardGap',
  'maxBackwardGap',
  'initialLargestReceived',
]);

function requireBoundedInt(name, value, min, max) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new RangeError(`${name} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

class EpochPacketNumberGuard {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    for (const field of Object.keys(options)) {
      if (!KNOWN_OPTIONS.has(field)) {
        throw new TypeError(`unknown option: ${field}`);
      }
    }
    const {
      enabled = false,
      maxPacketNumber = DEFAULT_MAX_PACKET_NUMBER,
      maxForwardGap = DEFAULT_MAX_FORWARD_GAP,
      maxBackwardGap = DEFAULT_MAX_BACKWARD_GAP,
      initialLargestReceived = -1,
    } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    this._enabled = enabled;
    this._maxPacketNumber = requireBoundedInt(
      'maxPacketNumber', maxPacketNumber, 0, Number.MAX_SAFE_INTEGER);
    this._maxForwardGap = requireBoundedInt(
      'maxForwardGap', maxForwardGap, 0, MAX_GAP_CAP);
    this._maxBackwardGap = requireBoundedInt(
      'maxBackwardGap', maxBackwardGap, 0, MAX_GAP_CAP);
    this._initialLargestReceived = requireBoundedInt(
      'initialLargestReceived', initialLargestReceived, -1,
      this._maxPacketNumber);
    this._clear();
  }

  _clear() {
    this._largestReceived = this._initialLargestReceived;
    this._lastEncoded = null;
    this._counters = {
      encoded: 0,
      encodesDenied: 0,
      decoded: 0,
      decodeAdvances: 0,
      decodeReordered: 0,
      decodesDenied: 0,
    };
  }

  _gate() {
    if (!this._enabled) return { status: 'disabled' };
    return null;
  }

  tryEncode(fullPacketNumber, largestAcked) {
    const gate = this._gate();
    if (gate) return gate;
    requireBoundedInt(
      'fullPacketNumber', fullPacketNumber, 0, this._maxPacketNumber);
    requireBoundedInt(
      'largestAcked', largestAcked, -1, this._maxPacketNumber);
    const deny = (reason) => {
      this._counters.encodesDenied += 1;
      return { status: 'denied', reason };
    };
    if (this._lastEncoded !== null && fullPacketNumber <= this._lastEncoded) {
      return deny('encode-not-monotonic');
    }
    if (fullPacketNumber <= largestAcked) {
      return deny('not-ahead-of-acked');
    }
    const unackedSpan = BigInt(fullPacketNumber) - BigInt(largestAcked);
    let lengthBytes = 0;
    for (let bytes = 1; bytes <= 4; bytes += 1) {
      const range = 1n << BigInt(8 * bytes);
      if (range > 2n * unackedSpan) {
        lengthBytes = bytes;
        break;
      }
    }
    if (lengthBytes === 0) {
      return deny('unacked-window-too-large');
    }
    const truncated = Number(
      BigInt(fullPacketNumber) % (1n << BigInt(8 * lengthBytes)));
    this._lastEncoded = fullPacketNumber;
    this._counters.encoded += 1;
    return { status: 'accepted', truncated, lengthBytes };
  }

  tryDecode(truncated, lengthBytes) {
    const gate = this._gate();
    if (gate) return gate;
    requireBoundedInt('lengthBytes', lengthBytes, 1, 4);
    const window = 1n << BigInt(8 * lengthBytes);
    if (!Number.isSafeInteger(truncated) || truncated < 0
        || BigInt(truncated) >= window) {
      throw new RangeError(
        `truncated must be an integer in [0, ${Number(window) - 1}]`);
    }
    const deny = (reason) => {
      this._counters.decodesDenied += 1;
      return { status: 'denied', reason };
    };
    const max = BigInt(this._maxPacketNumber);
    const expected = BigInt(this._largestReceived) + 1n;
    const halfWindow = window / 2n;
    const mask = window - 1n;
    let candidate = (expected & ~mask) | BigInt(truncated);
    if (candidate <= expected - halfWindow && candidate + window <= max) {
      candidate += window;
    } else if (candidate > expected + halfWindow && candidate >= window) {
      candidate -= window;
    }
    if (candidate > max) {
      return deny('packet-number-overflow');
    }
    if (candidate > expected + BigInt(this._maxForwardGap)) {
      return deny('forward-gap-too-large');
    }
    if (candidate < BigInt(this._largestReceived)
        - BigInt(this._maxBackwardGap)) {
      return deny('backward-gap-too-large');
    }
    const packetNumber = Number(candidate);
    const advanced = packetNumber > this._largestReceived;
    if (advanced) {
      this._largestReceived = packetNumber;
      this._counters.decodeAdvances += 1;
    } else {
      this._counters.decodeReordered += 1;
    }
    this._counters.decoded += 1;
    return { status: 'accepted', packetNumber, advanced };
  }

  reset() {
    if (!this._enabled) {
      throw new Error('reset() on a disabled EpochPacketNumberGuard');
    }
    this._clear();
    return { status: 'accepted' };
  }

  snapshot() {
    if (!this._enabled) return { status: 'disabled' };
    return {
      status: 'active',
      hasLargestReceived: this._largestReceived >= 0,
      hasEncoded: this._lastEncoded !== null,
      maxPacketNumber: this._maxPacketNumber,
      maxForwardGap: this._maxForwardGap,
      maxBackwardGap: this._maxBackwardGap,
      counters: { ...this._counters },
    };
  }
}

export { EpochPacketNumberGuard };
