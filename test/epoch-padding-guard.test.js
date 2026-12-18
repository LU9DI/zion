
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochPaddingGuard } from '../src/epoch-padding-guard.js';

test('disabled by default: holds no state, reset throws', () => {
  const g = new EpochPaddingGuard();
  assert.deepEqual(g.planOutbound(100), { status: 'disabled' });
  assert.deepEqual(g.verifyInbound(256, 100), { status: 'disabled' });
  assert.deepEqual(g.snapshot(), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
});

test('canonical bucket: smallest fit, empty payload to smallest', () => {
  const g = new EpochPaddingGuard({ enabled: true });
  assert.deepEqual(g.planOutbound(0), {
    status: 'planned', bucketBytes: 256, paddingBytes: 256,
  });
  assert.deepEqual(g.planOutbound(256), {
    status: 'planned', bucketBytes: 256, paddingBytes: 0,
  });
  assert.deepEqual(g.planOutbound(257), {
    status: 'planned', bucketBytes: 512, paddingBytes: 255,
  });
  assert.deepEqual(g.planOutbound(4096), {
    status: 'planned', bucketBytes: 4096, paddingBytes: 0,
  });
  const s = g.snapshot();
  assert.equal(s.planned, 4);
  assert.equal(s.totalCellBytes, 256 + 256 + 512 + 4096);
  assert.equal(s.totalPayloadBytes + s.totalPaddingBytes, s.totalCellBytes);
});

test('payload over largest bucket denied unmutated but for counter', () => {
  const g = new EpochPaddingGuard({ enabled: true });
  const before = g.snapshot();
  assert.deepEqual(g.planOutbound(4097), {
    status: 'denied', reason: 'exceeds-max-bucket',
  });
  const after = g.snapshot();
  assert.equal(after.deniedExceedsMaxBucket, before.deniedExceedsMaxBucket + 1);
  assert.equal(after.allowanceBytes, before.allowanceBytes);
  assert.equal(after.planned, before.planned);
  assert.equal(after.totalCellBytes, before.totalCellBytes);
});

test('padding budget: spend, earn-back, cap, denial unmutated', () => {
  const g = new EpochPaddingGuard({
    enabled: true,
    buckets: [256, 1024],
    maxCellBytes: 1024,
    initialPaddingAllowanceBytes: 300,
    paddingAllowanceCapBytes: 400,
    earnPercent: 50,
  });
  // payload 0 -> padding 256, earn 0: allowance 300 -> 44
  assert.equal(g.planOutbound(0).status, 'planned');
  assert.equal(g.snapshot().allowanceBytes, 44);
  // payload 0 again: padding 256 > 44 + 0 -> denied, nothing moves
  assert.deepEqual(g.planOutbound(0), {
    status: 'denied', reason: 'padding-budget',
  });
  assert.equal(g.snapshot().allowanceBytes, 44);
  assert.equal(g.snapshot().deniedPaddingBudget, 1);
  // payload 1024 -> padding 0, earn 512, capped: 44 + 512 -> 400
  assert.equal(g.planOutbound(1024).status, 'planned');
  assert.equal(g.snapshot().allowanceBytes, 400);
});

test('verifyInbound accepts only canonical bucket cells', () => {
  const g = new EpochPaddingGuard({ enabled: true });
  assert.deepEqual(g.verifyInbound(256, 0), {
    status: 'verified', bucketBytes: 256, paddingBytes: 256,
  });
  assert.deepEqual(g.verifyInbound(512, 257), {
    status: 'verified', bucketBytes: 512, paddingBytes: 255,
  });
  assert.equal(g.snapshot().verifiedInbound, 2);
  assert.equal(g.snapshot().status, 'active');
});

test('non-bucket cell latches failed; good cells never clear it', () => {
  const g = new EpochPaddingGuard({ enabled: true });
  assert.deepEqual(g.verifyInbound(300, 300), {
    status: 'failed', reason: 'non-bucket-cell',
  });
  assert.deepEqual(g.verifyInbound(256, 100), { status: 'failed' });
  assert.deepEqual(g.planOutbound(100), { status: 'failed' });
  const s = g.snapshot();
  assert.equal(s.status, 'failed');
  assert.equal(s.violations, 1);
  assert.equal(s.rejectedAfterFailure, 2);
  assert.equal(s.verifiedInbound, 0);
  assert.equal(s.planned, 0);
  g.reset();
  assert.equal(g.snapshot().status, 'active');
  assert.equal(g.verifyInbound(256, 100).status, 'verified');
});

test('over-padded (non-canonical) bucket latches failed', () => {
  const g = new EpochPaddingGuard({ enabled: true });
  // 100 fits 256; sending it in 4096 is over-padding / covert channel
  assert.deepEqual(g.verifyInbound(4096, 100), {
    status: 'failed', reason: 'non-canonical-bucket',
  });
});

test('payload larger than its cell latches failed', () => {
  const g = new EpochPaddingGuard({ enabled: true });
  assert.deepEqual(g.verifyInbound(256, 300), {
    status: 'failed', reason: 'payload-exceeds-cell',
  });
});

test('invalid options and inputs throw unmutated', () => {
  assert.throws(() => new EpochPaddingGuard({ nope: 1 }), /unknown option/);
  assert.throws(() => new EpochPaddingGuard({ enabled: 'yes' }), /boolean/);
  assert.throws(
    () => new EpochPaddingGuard({ enabled: true, buckets: [] }), /buckets/);
  assert.throws(
    () => new EpochPaddingGuard({ enabled: true, buckets: [512, 256] }),
    /strictly increasing/);
  assert.throws(
    () => new EpochPaddingGuard({ enabled: true, buckets: [8192] }),
    /maxCellBytes/);
  assert.throws(
    () => new EpochPaddingGuard({
      enabled: true,
      initialPaddingAllowanceBytes: 10,
      paddingAllowanceCapBytes: 5,
    }),
    /paddingAllowanceCapBytes/);
  assert.throws(
    () => new EpochPaddingGuard({ enabled: true, earnPercent: 101 }),
    /earnPercent/);

  const g = new EpochPaddingGuard({ enabled: true });
  g.planOutbound(100);
  const before = g.snapshot();
  for (const bad of [-1, 1.5, '100', NaN, 2 ** 31]) {
    assert.throws(() => g.planOutbound(bad), /payloadBytes/);
    assert.throws(() => g.verifyInbound(bad, 0), /cellBytes/);
    assert.throws(() => g.verifyInbound(256, bad), /payloadBytes/);
  }
  assert.deepEqual(g.snapshot(), before);
});

test('snapshot carries counts/buckets/allowance only, no IDs', () => {
  const g = new EpochPaddingGuard({ enabled: true });
  g.planOutbound(100);
  const keys = Object.keys(g.snapshot()).sort();
  assert.deepEqual(keys, [
    'allowanceBytes', 'buckets', 'deniedExceedsMaxBucket',
    'deniedPaddingBudget', 'maxCellBytes', 'planned',
    'rejectedAfterFailure', 'status', 'totalCellBytes',
    'totalPaddingBytes', 'totalPayloadBytes', 'verifiedInbound',
    'violations',
  ]);
});

// Deterministic randomized model: independent reimplementation of
// the semantics, compared exactly at every step.
test('randomized model (seed 0x5eed50, 200x200 steps)', () => {
  let seed = 0x5eed50;
  const rand = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 2 ** 32;
  };
  const buckets = [128, 384, 1024];
  const opts = {
    enabled: true,
    buckets,
    maxCellBytes: 1024,
    initialPaddingAllowanceBytes: 2000,
    paddingAllowanceCapBytes: 5000,
    earnPercent: 30,
  };
  const canonical = (p) => buckets.find((b) => p <= b) ?? null;

  for (let trial = 0; trial < 200; trial += 1) {
    const g = new EpochPaddingGuard(opts);
    const m = {
      state: 'active', allowance: 2000, planned: 0, dExceeds: 0,
      dBudget: 0, verified: 0, violations: 0, rejected: 0,
      totPayload: 0, totPadding: 0, totCell: 0,
    };
    for (let step = 0; step < 200; step += 1) {
      const op = Math.floor(rand() * 4);
      if (op <= 1) { // planOutbound
        const payload = Math.floor(rand() * 1400);
        const r = g.planOutbound(payload);
        if (m.state === 'failed') {
          m.rejected += 1;
          assert.deepEqual(r, { status: 'failed' });
        } else {
          const bucket = canonical(payload);
          if (bucket === null) {
            m.dExceeds += 1;
            assert.deepEqual(r, { status: 'denied', reason: 'exceeds-max-bucket' });
          } else {
            const padding = bucket - payload;
            const earn = Math.floor((payload * 30) / 100);
            if (padding > m.allowance + earn) {
              m.dBudget += 1;
              assert.deepEqual(r, { status: 'denied', reason: 'padding-budget' });
            } else {
              m.allowance = Math.min(5000, m.allowance + earn - padding);
              m.planned += 1;
              m.totPayload += payload;
              m.totPadding += padding;
              m.totCell += bucket;
              assert.deepEqual(r, {
                status: 'planned', bucketBytes: bucket, paddingBytes: padding,
              });
            }
          }
        }
      } else if (op === 2) { // verifyInbound
        const cell = [0, 100, 128, 200, 384, 1024, 2048][Math.floor(rand() * 7)];
        const payload = Math.floor(rand() * 1200);
        const r = g.verifyInbound(cell, payload);
        if (m.state === 'failed') {
          m.rejected += 1;
          assert.deepEqual(r, { status: 'failed' });
        } else {
          const canon = canonical(payload);
          const violation = payload > cell
            ? 'payload-exceeds-cell'
            : !buckets.includes(cell)
              ? 'non-bucket-cell'
              : canon === null || cell !== canon
                ? 'non-canonical-bucket'
                : null;
          if (violation !== null) {
            m.violations += 1;
            m.state = 'failed';
            assert.deepEqual(r, { status: 'failed', reason: violation });
          } else {
            m.verified += 1;
            assert.deepEqual(r, {
              status: 'verified', bucketBytes: cell,
              paddingBytes: cell - payload,
            });
          }
        }
      } else { // reset
        g.reset();
        Object.assign(m, {
          state: 'active', allowance: 2000, planned: 0, dExceeds: 0,
          dBudget: 0, verified: 0, violations: 0, rejected: 0,
          totPayload: 0, totPadding: 0, totCell: 0,
        });
      }
      const s = g.snapshot();
      assert.equal(s.status, m.state);
      assert.equal(s.allowanceBytes, m.allowance);
      assert.ok(s.allowanceBytes >= 0 && s.allowanceBytes <= 5000);
      assert.equal(s.planned, m.planned);
      assert.equal(s.deniedExceedsMaxBucket, m.dExceeds);
      assert.equal(s.deniedPaddingBudget, m.dBudget);
      assert.equal(s.verifiedInbound, m.verified);
      assert.equal(s.violations, m.violations);
      assert.equal(s.rejectedAfterFailure, m.rejected);
      assert.equal(s.totalPayloadBytes, m.totPayload);
      assert.equal(s.totalPaddingBytes, m.totPadding);
      assert.equal(s.totalCellBytes, m.totCell);
      assert.equal(s.totalPayloadBytes + s.totalPaddingBytes, s.totalCellBytes);
    }
  }
});
