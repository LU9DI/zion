import test from 'node:test';
import assert from 'node:assert/strict';
import {
  NETEM_PROFILES, createNetemChannel, runNetemExperiment,
  runNetemProfile, validateNetemProfile,
} from '../src/netem-impairment.js';

// Pre-registered gate (docs/netem-impairment.md): non-blackout
// profiles recover byte-exact under emulated loss/jitter/reorder/
// duplication/bandwidth limits, emitted frames are always an exact
// prefix, blackout fails closed, impairment is measurably present,
// bandwidth constrains virtual duration, exact replay by seed.
// Emulation only -- no public-network claim.
test('netem: all profiles pass the pre-registered gate', () => {
  const m = runNetemExperiment();
  assert.equal(m.kind, 'zion-netem-impairment-manifest');
  assert.deepEqual(m.profiles.map(r => r.profile),
    NETEM_PROFILES.map(p => p.name));
  for (const row of m.profiles) {
    assert.equal(row.prefixInvariant, true, row.profile);
    if (row.profile !== 'blackout') {
      assert.equal(row.recoveredExact, true, row.profile);
      assert.equal(row.emittedFrames, row.frames, row.profile);
      assert.equal(row.bufferedCells, 0, row.profile);
    }
  }
  assert.equal(m.gate.pass, true, JSON.stringify(m.gate));
});

test('netem: impairment is measured, not assumed', () => {
  const m = runNetemExperiment();
  const by = n => m.profiles.find(r => r.profile === n);
  assert.equal(by('clean').dropped, 0);
  assert.equal(by('clean').rounds, 0);
  assert.ok(by('lossy').firstPassDropped > 0);
  assert.ok(by('lossy').retransmittedCells > 0);
  assert.ok(by('jitter-reorder').inversions > 0);
  assert.ok(by('jitter-reorder').maxDisplacement > 0);
  assert.ok(by('harsh').duplicated > 0);
  assert.ok(by('harsh').duplicatesDropped > 0);
  assert.ok(by('constrained').virtualDurationMs >
    4 * by('clean').virtualDurationMs);
  const blackout = by('blackout');
  assert.equal(blackout.recoveredExact, false);
  assert.equal(blackout.emittedFrames, 0);
  assert.equal(blackout.dropped, blackout.offered);
});

test('netem: deterministic replay under the fixed seed', () => {
  assert.deepEqual(runNetemExperiment(), runNetemExperiment());
  const harsh = NETEM_PROFILES.find(p => p.name === 'harsh');
  assert.deepEqual(runNetemProfile(harsh), runNetemProfile(harsh));
});

test('netem: invalid profiles and cells fail closed', () => {
  const base = { ...NETEM_PROFILES[0] };
  assert.throws(() => validateNetemProfile({ ...base, lossRate: 2 }),
    /lossRate/);
  assert.throws(() => validateNetemProfile({ ...base, bogus: 1 }),
    /shape/);
  assert.throws(() => validateNetemProfile(
    { ...base, burstEvery: 4, burstLen: 4 }), /burstLen/);
  assert.throws(() => validateNetemProfile(
    { ...base, bandwidthBps: 0 }), /bandwidthBps/);
  assert.throws(() => validateNetemProfile(null), /shape/);
  const channel = createNetemChannel({ profile: base, seed: 1 });
  assert.throws(() => channel.transmit([new Uint8Array(10)]),
    /4096/);
  assert.throws(() => createNetemChannel({ profile: base, seed: 1.5 }),
    /seed/);
});
