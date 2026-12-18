import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochEndRegistry } from '../src/epoch-end-registry.js';
import { createReorderReceiver }
  from '../src/traffic-shaping-experiment.js';

// Local/in-process only: fake transport + real reorder receivers.
// Proves routing/isolation/budget, not WAN/NAT or the external
// canary (Lucas gate).
const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const C = 'c'.repeat(64);
const transport = () => {
  const sent = [];
  return { allowEpochEnd: true, sent,
    send: (socket, payload) => { sent.push({ socket, payload });
      return true; } };
};
const session = (t, onNack = null) => ({ transport: t,
  receiver: createReorderReceiver({ enabled: true, seed: 7 }),
  onNack });

test('disabled is not a passthrough; unknown peer creates nothing', () => {
  const off = new EpochEndRegistry();
  assert.equal(off.enabled, false);
  assert.throws(() => off.register(A, session(transport())), /disabled/);
  assert.throws(() => off.announce(A, {}, 1), /disabled/);
  assert.deepEqual(off.handleFrame({ type: 'EPOCH_END', endSeq: 1 },
    { fromNodeId: A }), { ok: false, reason: 'disabled', nack: null });

  const reg = new EpochEndRegistry({ enabled: true });
  const r = reg.handleFrame({ type: 'EPOCH_END', endSeq: 3 },
    { fromNodeId: A });
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'unknown-peer');
  assert.equal(reg.has(A), false);
  assert.equal(reg.snapshot().peers, 0);
  assert.equal(reg.snapshot().budgetAnnouncements, 0);
});

test('routing isolation: A drives only A receiver/onNack', () => {
  const reg = new EpochEndRegistry({ enabled: true });
  let nacksA = 0; let nacksB = 0;
  reg.register(A, session(transport(), () => nacksA++));
  reg.register(B, session(transport(), () => nacksB++));
  const r = reg.handleFrame({ type: 'EPOCH_END', endSeq: 2 },
    { fromNodeId: A });
  assert.equal(r.ok, true);
  assert.ok(Array.isArray(r.nack.missing));
  assert.equal(nacksA, 1);
  assert.equal(nacksB, 0);
  const snap = reg.snapshot();
  assert.equal(snap.perPeer[A].accepted, 1);
  assert.equal(snap.perPeer[B].accepted, 0);
  // Payload cannot select a session: B's id is not in the payload,
  // and a frame authenticated as C reaches neither receiver.
  assert.equal(reg.handleFrame({ type: 'EPOCH_END', endSeq: 2 },
    { fromNodeId: C }).reason, 'unknown-peer');
  assert.equal(nacksA + nacksB, 1);
});

test('aggregate budget: cap, no burn by malformed/unknown, no refund', () => {
  let at = 1000;
  const reg = new EpochEndRegistry({ enabled: true,
    maxTotalAnnouncementsPerWindow: 2, windowMs: 60000,
    now: () => at });
  let nacks = 0;
  reg.register(A, session(transport(), () => nacks++));
  reg.register(B, session(transport(), () => nacks++));
  // Malformed + unknown-peer frames consume no aggregate budget.
  assert.equal(reg.handleFrame({ type: 'EPOCH_END', endSeq: -1 },
    { fromNodeId: A }).ok, false);
  assert.equal(reg.handleFrame({ type: 'EPOCH_END', endSeq: 1, x: 1 },
    { fromNodeId: A }).ok, false);
  assert.equal(reg.handleFrame({ type: 'EPOCH_END', endSeq: 1 },
    { fromNodeId: C }).reason, 'unknown-peer');
  assert.equal(reg.snapshot().budgetAnnouncements, 0);
  // Two accepted across peers fill the window; the third is limited
  // before any receiver/onNack.
  assert.equal(reg.handleFrame({ type: 'EPOCH_END', endSeq: 1 },
    { fromNodeId: A }).ok, true);
  assert.equal(reg.handleFrame({ type: 'EPOCH_END', endSeq: 1 },
    { fromNodeId: B }).ok, true);
  const limited = reg.handleFrame({ type: 'EPOCH_END', endSeq: 1 },
    { fromNodeId: A });
  assert.deepEqual(limited,
    { ok: false, reason: 'registry-rate-limited', nack: null });
  assert.equal(nacks, 2);
  // Churn does not refund the window.
  assert.equal(reg.unregister(A), true);
  reg.register(A, session(transport(), () => nacks++));
  assert.equal(reg.handleFrame({ type: 'EPOCH_END', endSeq: 1 },
    { fromNodeId: A }).reason, 'registry-rate-limited');
  // Backwards clock never resets early; window roll does.
  at = 0;
  assert.equal(reg.handleFrame({ type: 'EPOCH_END', endSeq: 1 },
    { fromNodeId: A }).reason, 'registry-rate-limited');
  at = 1000 + 60000;
  assert.equal(reg.handleFrame({ type: 'EPOCH_END', endSeq: 1 },
    { fromNodeId: A }).ok, true);
  assert.equal(reg.snapshot().registryRateLimited, 3);
});

test('register/announce fail closed; failed register leaves nothing', () => {
  const reg = new EpochEndRegistry({ enabled: true, maxPeers: 1 });
  assert.throws(() => reg.register('nope', session(transport())),
    /SHA-256/);
  // Transport without allowEpochEnd: EpochEndWire refuses.
  assert.throws(() => reg.register(A,
    session({ allowEpochEnd: false, send: () => true })),
    /allowEpochEnd/);
  assert.equal(reg.has(A), false);
  assert.throws(() => reg.register(A,
    { ...session(transport()), bogus: 1 }), /Unknown/);
  const t = transport();
  reg.register(A, session(t));
  assert.throws(() => reg.register(A, session(transport())),
    /already registered/);
  assert.throws(() => reg.register(B, session(transport())),
    /maxPeers/);
  // Outbound announce routes to A's wire/transport only.
  reg.announce(A, 'sock-a', 9);
  assert.deepEqual(t.sent,
    [{ socket: 'sock-a', payload: { type: 'EPOCH_END', endSeq: 9 } }]);
  assert.throws(() => reg.announce(B, 'sock-b', 9), /unknown peer/);
  assert.throws(() => reg.announce(A, 'sock-a', -1), /malformed/);
  assert.equal(t.sent.length, 1);
  // Constructor validation: no off value for the aggregate cap.
  for (const bad of [{ maxTotalAnnouncementsPerWindow: null },
    { maxTotalAnnouncementsPerWindow: 0 }, { maxPeers: 0 },
    { windowMs: 0 }, { enabled: 'yes' }, { bogus: 1 }]) {
    assert.throws(() => new EpochEndRegistry(
      { enabled: true, ...bad }), TypeError, JSON.stringify(bad));
  }
});
