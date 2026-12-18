
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochConnectionIdGuard } from '../src/epoch-connection-id-guard.js';

test('disabled by default: no state, reset throws, canSend unchanged', () => {
  const g = new EpochConnectionIdGuard();
  assert.equal(g.noteIssued({ seq: 0 }).status, 'disabled');
  assert.equal(g.rotate().status, 'disabled');
  assert.equal(g.useSeq(0).status, 'disabled');
  assert.deepEqual(g.canSend(), { status: 'disabled', canSend: true });
  assert.deepEqual(g.drainRetirements(), { status: 'disabled', seqs: [] });
  assert.equal(g.noteRetirementAcked(0).status, 'disabled');
  assert.deepEqual(g.snapshot(), { enabled: false, state: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
});

test('issue, rotate prefers fresh lowest, canSend tracks current', () => {
  const g = new EpochConnectionIdGuard({ enabled: true });
  assert.equal(g.canSend().canSend, false);
  assert.equal(g.rotate().status, 'no-cid-available');
  g.noteIssued({ seq: 0 });
  g.noteIssued({ seq: 1 });
  g.noteIssued({ seq: 2 });
  assert.deepEqual(g.rotate(), { status: 'rotated', seq: 0, fresh: true });
  assert.equal(g.canSend().canSend, true);
  assert.deepEqual(g.rotate(), { status: 'rotated', seq: 1, fresh: true });
  assert.deepEqual(g.rotate(), { status: 'rotated', seq: 2, fresh: true });
  // All used: falls back to lowest other than current, not fresh.
  assert.deepEqual(g.rotate(), { status: 'rotated', seq: 0, fresh: false });
});

test('retirePriorTo retires below watermark, clears current, queues announcement', () => {
  const g = new EpochConnectionIdGuard({ enabled: true });
  g.noteIssued({ seq: 0 }); g.noteIssued({ seq: 1 }); g.noteIssued({ seq: 2 });
  g.useSeq(1);
  const r = g.noteIssued({ seq: 3, retirePriorTo: 2 });
  assert.deepEqual(r, { status: 'issued', retiredCount: 2, activeCount: 2, needsRotation: true });
  assert.equal(g.canSend().canSend, false); // fail-closed until rotate
  assert.deepEqual(g.drainRetirements(1), { status: 'ok', seqs: [0] });
  assert.deepEqual(g.drainRetirements(), { status: 'ok', seqs: [1] });
  assert.deepEqual(g.drainRetirements(), { status: 'ok', seqs: [] });
  g.noteRetirementAcked(0); g.noteRetirementAcked(1);
  assert.throws(() => g.noteRetirementAcked(1), /not awaiting/);
  assert.equal(g.rotate().seq, 2);
  const s = g.snapshot();
  assert.equal(s.issued, 4); assert.equal(s.retired, 2);
  assert.equal(s.retirementsAnnounced, 2); assert.equal(s.retirementsAcked, 2);
  assert.equal(s.pendingRetirements, 0); assert.equal(s.awaitingAck, 0);
});

test('peer inconsistency latches failed, mutates nothing else, only reset clears', () => {
  for (const bad of [
    { seq: 5, retirePriorTo: 6 }, // beyond seq
  ]) {
    const g = new EpochConnectionIdGuard({ enabled: true });
    g.noteIssued({ seq: 0 });
    const before = g.snapshot();
    const r = g.noteIssued(bad);
    assert.equal(r.status, 'cid-failed');
    assert.equal(r.reason, 'retire-prior-to-beyond-seq');
    const after = g.snapshot();
    assert.equal(after.state, 'failed');
    assert.equal(after.activeCount, before.activeCount);
    assert.equal(after.issued, before.issued);
    // Later good frame does not clear the latch.
    assert.equal(g.noteIssued({ seq: 1 }).reason, 'already-failed');
    assert.equal(g.rotate().status, 'cid-failed');
    assert.equal(g.canSend().canSend, false);
    g.reset();
    assert.equal(g.snapshot().state, 'active');
    assert.equal(g.noteIssued({ seq: 0 }).status, 'issued');
  }
});

test('watermark regression and seq reissue latch', () => {
  const g = new EpochConnectionIdGuard({ enabled: true });
  g.noteIssued({ seq: 0 }); g.noteIssued({ seq: 1, retirePriorTo: 1 });
  assert.equal(g.noteIssued({ seq: 2, retirePriorTo: 0 }).reason, 'retire-prior-to-regression');

  const h = new EpochConnectionIdGuard({ enabled: true });
  h.noteIssued({ seq: 0 });
  assert.equal(h.noteIssued({ seq: 0 }).reason, 'seq-reissued'); // active
  const k = new EpochConnectionIdGuard({ enabled: true });
  k.noteIssued({ seq: 0 }); k.noteIssued({ seq: 1, retirePriorTo: 1 });
  // Retired seq reissue: retirePriorTo(1) > seq(0) trips first; either way it latches.
  assert.equal(k.noteIssued({ seq: 0, retirePriorTo: 1 }).status, 'cid-failed');
});

test('active limit: retirement in same frame makes room, else latch', () => {
  const g = new EpochConnectionIdGuard({ enabled: true, maxActiveCids: 2 });
  g.noteIssued({ seq: 0 }); g.noteIssued({ seq: 1 });
  assert.equal(g.noteIssued({ seq: 2, retirePriorTo: 1 }).status, 'issued');
  assert.equal(g.snapshot().activeCount, 2);
  assert.equal(g.noteIssued({ seq: 3, retirePriorTo: 1 }).reason, 'active-limit-exceeded');
});

test('retirement queue overflow latches (flood bound)', () => {
  const g = new EpochConnectionIdGuard({ enabled: true, maxActiveCids: 4, maxPendingRetirements: 2 });
  g.noteIssued({ seq: 0 }); g.noteIssued({ seq: 1 }); g.noteIssued({ seq: 2 });
  // Retiring 0,1 fits exactly (2 pending).
  assert.equal(g.noteIssued({ seq: 3, retirePriorTo: 2 }).status, 'issued');
  // Retiring 2 would make 3 pending > 2: latch, nothing mutated.
  const r = g.noteIssued({ seq: 4, retirePriorTo: 3 });
  assert.equal(r.reason, 'retirement-queue-overflow');
  assert.equal(g.snapshot().activeCount, 2); // seqs 2,3 still active
  // Draining+acking after failure still works for cleanup.
  assert.deepEqual(g.drainRetirements().seqs, [0, 1]);
  g.noteRetirementAcked(0); g.noteRetirementAcked(1);
});

test('invalid input throws unmutated; useSeq non-active is caller bug', () => {
  const g = new EpochConnectionIdGuard({ enabled: true });
  g.noteIssued({ seq: 0 });
  const before = g.snapshot();
  for (const bad of [{ seq: -1 }, { seq: 1.5 }, { seq: '1' }, { seq: 1, retirePriorTo: -1 },
    { seq: 1, extra: 1 }, null, []]) {
    assert.throws(() => g.noteIssued(bad));
  }
  assert.throws(() => g.useSeq(9), /not an active/);
  assert.throws(() => g.drainRetirements(-1));
  assert.deepEqual(g.snapshot(), before);
  assert.throws(() => new EpochConnectionIdGuard({ enabled: 'yes' }));
  assert.throws(() => new EpochConnectionIdGuard({ maxActiveCids: 0 }));
  assert.throws(() => new EpochConnectionIdGuard({ maxPendingRetirements: 1025 }));
  assert.throws(() => new EpochConnectionIdGuard({ nope: 1 }));
});

test('snapshot carries counts only, no seq values', () => {
  const g = new EpochConnectionIdGuard({ enabled: true });
  g.noteIssued({ seq: 424242 }); g.useSeq(424242);
  const s = g.snapshot();
  assert.equal(JSON.stringify(s).includes('424242'), false);
  assert.equal(s.hasCurrent, true);
});

// Deterministic randomized model: honest issuer + occasional forged frames.
test('randomized model (seeded): invariants hold, latch iff inconsistency', () => {
  let seed = 0x5eed47;
  const rnd = () => { // mulberry32
    seed |= 0; seed = (seed + 0x6D2B79F5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  for (let trial = 0; trial < 200; trial++) {
    const maxActive = 2 + Math.floor(rnd() * 4);
    const maxPending = 2 + Math.floor(rnd() * 6);
    const g = new EpochConnectionIdGuard({ enabled: true, maxActiveCids: maxActive, maxPendingRetirements: maxPending });
    // Model mirrors the spec independently.
    let active = new Set(); let watermark = 0; let queue = []; let awaiting = new Set();
    let failed = false; let nextSeq = 0;
    for (let step = 0; step < 200; step++) {
      const roll = rnd();
      if (roll < 0.55) { // issue (sometimes forged)
        const forged = rnd() < 0.15;
        const seq = forged && nextSeq > 0 && rnd() < 0.5
          ? Math.floor(rnd() * nextSeq) // reissue attempt
          : nextSeq;
        const retirePriorTo = forged && rnd() < 0.3
          ? seq + 1 // beyond seq
          : Math.min(seq, watermark + Math.floor(rnd() * 3));
        const retiring = [...active].filter((s) => s < retirePriorTo);
        const inconsistent = !failed && (
          retirePriorTo > seq || retirePriorTo < watermark ||
          seq < watermark || active.has(seq) || queue.includes(seq) || awaiting.has(seq) ||
          active.size - retiring.length + 1 > maxActive ||
          queue.length + awaiting.size + retiring.length > maxPending);
        const r = g.noteIssued({ seq, retirePriorTo });
        if (failed) {
          assert.equal(r.reason, 'already-failed');
        } else if (inconsistent) {
          assert.equal(r.status, 'cid-failed', `trial ${trial} step ${step}`);
          failed = true;
        } else {
          assert.equal(r.status, 'issued', `trial ${trial} step ${step}`);
          for (const s of retiring) { active.delete(s); queue.push(s); }
          watermark = retirePriorTo; active.add(seq);
          if (seq >= nextSeq) nextSeq = seq + 1;
        }
      } else if (roll < 0.7) { // drain + ack some
        const { seqs } = g.drainRetirements(Math.floor(rnd() * 3));
        assert.deepEqual(seqs, queue.splice(0, seqs.length));
        for (const s of seqs) awaiting.add(s);
        for (const s of [...awaiting]) if (rnd() < 0.7) { g.noteRetirementAcked(s); awaiting.delete(s); }
      } else if (roll < 0.85) { // rotate
        const r = g.rotate();
        if (failed) assert.equal(r.status, 'cid-failed');
        else if (r.status === 'rotated') assert.ok(active.has(r.seq));
        else assert.equal(r.status, 'no-cid-available');
      } else { // canSend consistency
        const r = g.canSend();
        if (failed) assert.equal(r.canSend, false);
        if (r.canSend) assert.ok(active.size > 0);
      }
      const s = g.snapshot();
      assert.equal(s.activeCount, active.size);
      assert.ok(s.activeCount <= maxActive);
      assert.ok(s.pendingRetirements + s.awaitingAck <= maxPending);
      assert.equal(s.state, failed ? 'failed' : 'active');
    }
  }
});
