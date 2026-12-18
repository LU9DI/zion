
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochPacketNumberGuard } from '../src/epoch-packet-number-guard.js';

test('disabled by default: no state, reset throws', () => {
  const g = new EpochPacketNumberGuard();
  assert.deepEqual(g.tryEncode(0, -1), { status: 'disabled' });
  assert.deepEqual(g.tryDecode(0, 1), { status: 'disabled' });
  assert.deepEqual(g.snapshot(), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
});

test('encode: smallest length covering twice the unacked span', () => {
  const g = new EpochPacketNumberGuard({ enabled: true });
  // span 127 -> 1 byte (256 > 254); span 128 -> 2 bytes.
  assert.deepEqual(g.tryEncode(126, -1),
    { status: 'accepted', truncated: 126, lengthBytes: 1 });
  assert.deepEqual(g.tryEncode(127, -1),
    { status: 'accepted', truncated: 127, lengthBytes: 2 });
  // Truncation keeps only the low bytes.
  const h = new EpochPacketNumberGuard({ enabled: true });
  assert.deepEqual(h.tryEncode(0x1234, 0x1200),
    { status: 'accepted', truncated: 0x34, lengthBytes: 1 });
  const i = new EpochPacketNumberGuard({ enabled: true });
  assert.deepEqual(i.tryEncode(0x123456, 0),
    { status: 'accepted', truncated: 0x123456, lengthBytes: 3 });
});

test('encode denials: monotonic, acked, window; state unmutated', () => {
  const g = new EpochPacketNumberGuard({ enabled: true });
  assert.equal(g.tryEncode(10, -1).status, 'accepted');
  assert.deepEqual(g.tryEncode(10, -1),
    { status: 'denied', reason: 'encode-not-monotonic' });
  assert.deepEqual(g.tryEncode(9, -1),
    { status: 'denied', reason: 'encode-not-monotonic' });
  assert.deepEqual(g.tryEncode(20, 20),
    { status: 'denied', reason: 'not-ahead-of-acked' });
  // Span >= 2^31 cannot fit twice in 4 bytes.
  assert.deepEqual(g.tryEncode(2 ** 31, -1),
    { status: 'denied', reason: 'unacked-window-too-large' });
  // Denials did not move lastEncoded: 11 still encodes.
  assert.equal(g.tryEncode(11, -1).status, 'accepted');
  const snap = g.snapshot();
  assert.equal(snap.counters.encoded, 2);
  assert.equal(snap.counters.encodesDenied, 4);
  assert.equal(snap.hasEncoded, true);
});

test('decode: RFC 9000 Appendix A example and window edges', () => {
  // largest received 0xa82f30ea, truncated 0x9b32 (2 bytes)
  // reconstructs 0xa82f9b32.
  const g = new EpochPacketNumberGuard({
    enabled: true, initialLargestReceived: 0xa82f30ea,
  });
  assert.deepEqual(g.tryDecode(0x9b32, 2), {
    status: 'accepted', packetNumber: 0xa82f9b32, advanced: true,
  });
  // Expected 1000, 1-byte window: (872, 1128] reconstructs.
  const h = new EpochPacketNumberGuard({
    enabled: true, initialLargestReceived: 999,
  });
  assert.deepEqual(h.tryDecode(1128 % 256, 1),
    { status: 'accepted', packetNumber: 1128, advanced: true });
  const i = new EpochPacketNumberGuard({
    enabled: true, initialLargestReceived: 999,
  });
  // 873 is inside; 872 aliases up to 1128 (half-open window).
  assert.equal(i.tryDecode(873 % 256, 1).packetNumber, 873);
  const j = new EpochPacketNumberGuard({
    enabled: true, initialLargestReceived: 999,
  });
  assert.equal(j.tryDecode(872 % 256, 1).packetNumber, 1128);
});

test('decode: reordered/duplicate accepted, window never regresses', () => {
  const g = new EpochPacketNumberGuard({ enabled: true });
  assert.deepEqual(g.tryDecode(5, 1),
    { status: 'accepted', packetNumber: 5, advanced: true });
  assert.deepEqual(g.tryDecode(5, 1),
    { status: 'accepted', packetNumber: 5, advanced: false });
  assert.deepEqual(g.tryDecode(3, 1),
    { status: 'accepted', packetNumber: 3, advanced: false });
  assert.deepEqual(g.tryDecode(6, 1),
    { status: 'accepted', packetNumber: 6, advanced: true });
  const snap = g.snapshot();
  assert.equal(snap.counters.decoded, 4);
  assert.equal(snap.counters.decodeAdvances, 2);
  assert.equal(snap.counters.decodeReordered, 2);
  assert.equal(snap.hasLargestReceived, true);
});

test('decode denials: forward/backward gap and overflow, unmutated', () => {
  const g = new EpochPacketNumberGuard({
    enabled: true, maxForwardGap: 10, maxBackwardGap: 10,
    initialLargestReceived: 1000,
  });
  // Candidate 1011 is 10 ahead of expected 1001: allowed edge is
  // expected+10, so 1012 (via 2-byte truncation) is denied.
  assert.deepEqual(g.tryDecode(1012, 2),
    { status: 'denied', reason: 'forward-gap-too-large' });
  assert.deepEqual(g.tryDecode(989, 2),
    { status: 'denied', reason: 'backward-gap-too-large' });
  // Denials unmutated: the honest next packet still decodes.
  assert.deepEqual(g.tryDecode(1001, 2),
    { status: 'accepted', packetNumber: 1001, advanced: true });

  const top = new EpochPacketNumberGuard({
    enabled: true, maxPacketNumber: 255, initialLargestReceived: 255,
  });
  assert.deepEqual(top.tryDecode(0, 1),
    { status: 'denied', reason: 'packet-number-overflow' });
  // An old packet near the top still reconstructs downward.
  assert.deepEqual(top.tryDecode(200, 1),
    { status: 'accepted', packetNumber: 200, advanced: false });
});

test('encode/decode round-trip at a receiver that only saw acked', () => {
  for (const acked of [-1, 0, 999, 0xa82f30ea]) {
    for (const step of [1, 2, 63, 126, 127, 128, 1000, 30000]) {
      const full = acked + step;
      const sender = new EpochPacketNumberGuard({ enabled: true });
      const enc = sender.tryEncode(full, acked);
      assert.equal(enc.status, 'accepted', `acked=${acked} step=${step}`);
      const receiver = new EpochPacketNumberGuard({
        enabled: true, initialLargestReceived: acked,
      });
      assert.deepEqual(receiver.tryDecode(enc.truncated, enc.lengthBytes),
        { status: 'accepted', packetNumber: full, advanced: true });
    }
  }
});

test('invalid options/input throw and mutate nothing', () => {
  assert.throws(() => new EpochPacketNumberGuard({ nope: 1 }), TypeError);
  assert.throws(() => new EpochPacketNumberGuard({ enabled: 'yes' }), TypeError);
  assert.throws(
    () => new EpochPacketNumberGuard({ enabled: true, maxForwardGap: -1 }),
    RangeError);
  assert.throws(
    () => new EpochPacketNumberGuard({
      enabled: true, maxPacketNumber: 10, initialLargestReceived: 11,
    }), RangeError);
  const g = new EpochPacketNumberGuard({ enabled: true });
  assert.throws(() => g.tryEncode(-1, -1), RangeError);
  assert.throws(() => g.tryEncode(1.5, -1), RangeError);
  assert.throws(() => g.tryDecode(256, 1), RangeError);
  assert.throws(() => g.tryDecode(0, 5), RangeError);
  assert.throws(() => g.tryDecode(0, 0), RangeError);
  assert.deepEqual(g.snapshot().counters, {
    encoded: 0, encodesDenied: 0, decoded: 0,
    decodeAdvances: 0, decodeReordered: 0, decodesDenied: 0,
  });
  assert.equal(g.snapshot().hasLargestReceived, false);
});

test('reset restores seed and clears encode/decode state', () => {
  const g = new EpochPacketNumberGuard({
    enabled: true, initialLargestReceived: 41,
  });
  g.tryEncode(100, -1);
  g.tryDecode(42, 1);
  assert.deepEqual(g.reset(), { status: 'accepted' });
  assert.equal(g.snapshot().hasEncoded, false);
  assert.deepEqual(g.tryDecode(42, 1),
    { status: 'accepted', packetNumber: 42, advanced: true });
  assert.equal(g.tryEncode(100, -1).status, 'accepted');
});

test('snapshot exposes counts/flags/config only, no number values', () => {
  const g = new EpochPacketNumberGuard({
    enabled: true, initialLargestReceived: 123456,
  });
  g.tryEncode(200000, -1);
  g.tryDecode(123457 % 65536, 2);
  const snap = g.snapshot();
  assert.equal(JSON.stringify(snap).includes('123456'), false);
  assert.equal(JSON.stringify(snap).includes('200000'), false);
  assert.equal(snap.status, 'active');
});

// Deterministic randomized differential model. The model uses
// plain-number window looping (a different code path from the
// BigInt branch adjustment in the guard) over a small number
// space, and predicts every result object exactly.
test('randomized differential model (seed 0x5eed58, 4000 ops)', () => {
  let seed = 0x5eed58;
  const rand = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 4294967296;
  };
  const MAX = 100000;
  const FWD = 500;
  const BWD = 500;
  const guard = new EpochPacketNumberGuard({
    enabled: true, maxPacketNumber: MAX,
    maxForwardGap: FWD, maxBackwardGap: BWD,
    initialLargestReceived: 50000,
  });
  const model = {
    largest: 50000, lastEncoded: null,
    encoded: 0, encodesDenied: 0, decoded: 0,
    advances: 0, reordered: 0, decodesDenied: 0,
  };
  const modelEncode = (full, acked) => {
    const deny = (reason) => {
      model.encodesDenied += 1;
      return { status: 'denied', reason };
    };
    if (model.lastEncoded !== null && full <= model.lastEncoded) {
      return deny('encode-not-monotonic');
    }
    if (full <= acked) return deny('not-ahead-of-acked');
    const span = full - acked;
    let len = 0;
    for (let b = 1; b <= 4; b += 1) {
      if (256 ** b > 2 * span) { len = b; break; }
    }
    if (len === 0) return deny('unacked-window-too-large');
    model.lastEncoded = full;
    model.encoded += 1;
    return { status: 'accepted', truncated: full % (256 ** len), lengthBytes: len };
  };
  const modelDecode = (truncated, len) => {
    const deny = (reason) => {
      model.decodesDenied += 1;
      return { status: 'denied', reason };
    };
    const win = 256 ** len;
    const expected = model.largest + 1;
    let candidate = Math.floor(expected / win) * win + truncated;
    if (candidate <= expected - win / 2 && candidate + win <= MAX) {
      candidate += win;
    } else if (candidate > expected + win / 2 && candidate >= win) {
      candidate -= win;
    }
    if (candidate > MAX) return deny('packet-number-overflow');
    if (candidate > expected + FWD) return deny('forward-gap-too-large');
    if (candidate < model.largest - BWD) return deny('backward-gap-too-large');
    const advanced = candidate > model.largest;
    if (advanced) { model.largest = candidate; model.advances += 1; }
    else model.reordered += 1;
    model.decoded += 1;
    return { status: 'accepted', packetNumber: candidate, advanced };
  };

  for (let op = 0; op < 4000; op += 1) {
    const pick = rand();
    if (pick < 0.4) {
      const full = Math.floor(rand() * (MAX + 1));
      const acked = Math.floor(rand() * (MAX + 1)) - 1;
      assert.deepEqual(guard.tryEncode(full, acked),
        modelEncode(full, acked), `encode op ${op}`);
    } else if (pick < 0.95) {
      const len = 1 + Math.floor(rand() * 3);
      // Bias truncated values near the model's window so both
      // acceptance and gap denials occur frequently.
      const near = model.largest + Math.floor(rand() * 2400) - 1200;
      const truncated = ((near % (256 ** len)) + 256 ** len) % (256 ** len);
      assert.deepEqual(guard.tryDecode(truncated, len),
        modelDecode(truncated, len), `decode op ${op}`);
    } else {
      assert.deepEqual(guard.reset(), { status: 'accepted' });
      model.largest = 50000;
      model.lastEncoded = null;
      model.encoded = 0; model.encodesDenied = 0; model.decoded = 0;
      model.advances = 0; model.reordered = 0; model.decodesDenied = 0;
    }
    const snap = guard.snapshot();
    assert.deepEqual(snap.counters, {
      encoded: model.encoded,
      encodesDenied: model.encodesDenied,
      decoded: model.decoded,
      decodeAdvances: model.advances,
      decodeReordered: model.reordered,
      decodesDenied: model.decodesDenied,
    }, `counters op ${op}`);
    assert.equal(snap.hasLargestReceived, model.largest >= 0);
    assert.equal(snap.hasEncoded, model.lastEncoded !== null);
  }
});
