// Deterministic netem-style impairment harness (opt-in, synthetic,
// virtual time only; docs/netem-impairment.md). No sockets, no timers,
// no default/wire change: cells from the existing cell codec cross a
// seeded virtual channel (loss, duplication, jitter, block reorder,
// bandwidth serialization, burst loss) into the existing reorder
// receiver, and recovery runs only through nackThrough(endSeq) ->
// createRetransmitSender.handleNack(), with retransmits crossing the
// same impaired channel. This proves the recovery contract under
// emulated impairment; it is NOT evidence about a real public
// network and does not replace the external 72h canary (Lucas gate:
// hosts/cost/CA/genesis/TTL).
//
// Gate pre-registered before measuring: every non-blackout profile
// recovers byte-exact in order within its round cap; emitted frames
// are an exact prefix of the originals after every single receive
// (no partial/duplicate emission, even mid-recovery); the blackout
// profile (100% loss) fails closed -- rounds exhaust, nothing is
// emitted, recovery is reported false, never faked; reorder/loss/
// duplication profiles measurably impair (inversions/drops/dups > 0,
// guaranteed by deterministic dropEvery/dupEvery/reorderSpan terms,
// not left to seed luck); the bandwidth-constrained profile's
// virtual duration is >4x the clean profile's; exact replay under
// the fixed seed. Invalid profiles throw before any cell moves.
import {
  SHAPING, createCellCodec, createReorderReceiver,
  createRetransmitSender, rng,
} from './traffic-shaping-experiment.js';

export const NETEM_PROFILES = Object.freeze([
  Object.freeze({ name: 'clean', lossRate: 0, dupRate: 0,
    baseDelayMs: 5, jitterMs: 0, reorderSpan: 0, reorderStepMs: 0,
    bandwidthBps: 100_000_000, maxRounds: 4 }),
  Object.freeze({ name: 'lossy', lossRate: 0.03, dropEvery: 9,
    dupRate: 0, dupEvery: 13, baseDelayMs: 30, jitterMs: 10,
    reorderSpan: 0, reorderStepMs: 0, bandwidthBps: 10_000_000,
    maxRounds: 12 }),
  Object.freeze({ name: 'jitter-reorder', lossRate: 0, dupRate: 0.01,
    dupEvery: 17, baseDelayMs: 40, jitterMs: 15, reorderSpan: 16,
    reorderStepMs: 6, bandwidthBps: 10_000_000, maxRounds: 8 }),
  Object.freeze({ name: 'constrained', lossRate: 0.01, dropEvery: 21,
    dupRate: 0, baseDelayMs: 80, jitterMs: 20, reorderSpan: 4,
    reorderStepMs: 10, bandwidthBps: 128_000, maxRounds: 12 }),
  Object.freeze({ name: 'harsh', lossRate: 0.08, burstEvery: 23,
    burstLen: 3, dupRate: 0.02, dupEvery: 11, baseDelayMs: 60,
    jitterMs: 25, reorderSpan: 8, reorderStepMs: 4,
    bandwidthBps: 2_000_000, maxRounds: 16 }),
  Object.freeze({ name: 'blackout', lossRate: 1, dupRate: 0,
    baseDelayMs: 10, jitterMs: 0, reorderSpan: 0, reorderStepMs: 0,
    bandwidthBps: 10_000_000, maxRounds: 4 }),
]);

const KNOWN = ['name', 'lossRate', 'dropEvery', 'burstEvery',
  'burstLen', 'dupRate', 'dupEvery', 'baseDelayMs', 'jitterMs',
  'reorderSpan', 'reorderStepMs', 'bandwidthBps', 'maxRounds'];

export function validateNetemProfile(profile) {
  const bad = why => new TypeError(`netem profile: ${why}`);
  if (!profile || typeof profile !== 'object' || Array.isArray(profile) ||
      Reflect.ownKeys(profile).some(k => !KNOWN.includes(k))) {
    throw bad('unknown or missing shape');
  }
  const p = { dropEvery: 0, burstEvery: 0, burstLen: 0, dupEvery: 0,
    ...profile };
  if (typeof p.name !== 'string' || p.name.length === 0) {
    throw bad('name must be a non-empty string');
  }
  for (const k of ['lossRate', 'dupRate']) {
    if (!Number.isFinite(p[k]) || p[k] < 0 || p[k] > 1) {
      throw bad(`${k} must be within [0, 1]`);
    }
  }
  for (const k of ['dropEvery', 'burstEvery', 'burstLen', 'dupEvery',
    'reorderSpan']) {
    if (!Number.isInteger(p[k]) || p[k] < 0 || p[k] > 100000) {
      throw bad(`${k} must be a non-negative integer`);
    }
  }
  if ((p.burstEvery === 0) !== (p.burstLen === 0) ||
      p.burstLen >= p.burstEvery && p.burstEvery !== 0) {
    throw bad('burstLen must be within [1, burstEvery)');
  }
  if (p.reorderSpan === 1) throw bad('reorderSpan must be 0 or >= 2');
  for (const k of ['baseDelayMs', 'jitterMs', 'reorderStepMs']) {
    if (!Number.isFinite(p[k]) || p[k] < 0 || p[k] > 60000) {
      throw bad(`${k} must be within [0, 60000]`);
    }
  }
  if (!Number.isFinite(p.bandwidthBps) || p.bandwidthBps <= 0 ||
      p.bandwidthBps > 1e12) {
    throw bad('bandwidthBps must be positive');
  }
  if (!Number.isInteger(p.maxRounds) || p.maxRounds < 0 ||
      p.maxRounds > 64) {
    throw bad('maxRounds must be an integer within [0, 64]');
  }
  return Object.freeze(p);
}

const seqOf = cell =>
  new DataView(cell.buffer, cell.byteOffset, cell.byteLength)
    .getUint32(4);

/**
 * Seeded virtual-time channel. transmit(cells, startMs) returns the
 * arrivals sorted by virtual arrival time; dropped cells never
 * arrive, duplicated cells arrive twice. Serialization delay from
 * bandwidthBps spaces sends; jitter and the deterministic
 * reorderSpan term (earlier cells in a block delayed more) reorder
 * arrivals. State (cell index, next send slot) carries across calls
 * so retransmits face the same impairment process.
 */
export function createNetemChannel({ profile, seed = 1 } = {}) {
  const p = validateNetemProfile(profile);
  if (!Number.isInteger(seed)) {
    throw new TypeError('netem channel: seed must be an integer');
  }
  const r = rng(seed ^ 0x9e7e);
  const serializationMs = SHAPING.cellBytes * 8 * 1000 / p.bandwidthBps;
  let index = 0, nextSendMs = 0;
  const stats = { offered: 0, dropped: 0, duplicated: 0, delivered: 0 };
  return Object.freeze({
    profile: p,
    transmit(cells, startMs = 0) {
      if (!Array.isArray(cells) ||
          cells.some(c => !(c instanceof Uint8Array) ||
            c.length !== SHAPING.cellBytes) ||
          !Number.isFinite(startMs) || startMs < 0) {
        throw new TypeError('netem channel: cells must be 4096 B ' +
          'Uint8Arrays and startMs non-negative');
      }
      const arrivals = [];
      for (const cell of cells) {
        const i = index++;
        stats.offered++;
        const sendMs = Math.max(startMs, nextSendMs);
        nextSendMs = sendMs + serializationMs;
        const burst = p.burstEvery > 0 && i % p.burstEvery < p.burstLen;
        const periodic = p.dropEvery > 0 &&
          i % p.dropEvery === p.dropEvery - 1;
        if (burst || periodic || r() < p.lossRate) {
          stats.dropped++;
          continue;
        }
        const reorderMs = p.reorderSpan > 1
          ? (p.reorderSpan - 1 - (i % p.reorderSpan)) * p.reorderStepMs
          : 0;
        const jitter = p.jitterMs > 0
          ? (r() * 2 - 1) * p.jitterMs : 0;
        const atMs = sendMs + p.baseDelayMs + reorderMs +
          Math.max(jitter, -p.baseDelayMs);
        arrivals.push({ cell, seq: seqOf(cell), atMs });
        stats.delivered++;
        if ((p.dupEvery > 0 && i % p.dupEvery === p.dupEvery - 1) ||
            r() < p.dupRate) {
          arrivals.push({ cell, seq: seqOf(cell), atMs: atMs + 1 });
          stats.duplicated++;
          stats.delivered++;
        }
      }
      arrivals.sort((a, b) => a.atMs - b.atMs || a.seq - b.seq);
      return arrivals;
    },
    stats() { return { ...stats }; },
  });
}

const DEFAULT_FRAME_SIZES = Object.freeze(
  [1, 100, 4096, 32768, 65536, 100000, 3, 8192]);

/** Run one profile end to end; returns its evidence-manifest row. */
export function runNetemProfile(profile, { seed = 20261217,
  frameSizes = DEFAULT_FRAME_SIZES } = {}) {
  const p = validateNetemProfile(profile);
  const r = rng(seed ^ 0xf7a9);
  const frames = frameSizes.map(n =>
    Uint8Array.from({ length: n }, () => Math.floor(r() * 256)));
  const enc = createCellCodec({ enabled: true, seed });
  const cells = [...enc.encode(frames), ...enc.flush()];
  const tx = createRetransmitSender({ enabled: true,
    maxRetainedCells: 256 });
  cells.forEach(c => tx.record(c));
  const rx = createReorderReceiver({ enabled: true, seed });
  const channel = createNetemChannel({ profile: p, seed });
  const endSeq = seqOf(cells[cells.length - 1]);

  const emitted = [];
  let prefixInvariant = true;
  const feed = arrivals => {
    let lastMs = 0;
    for (const a of arrivals) {
      lastMs = Math.max(lastMs, a.atMs);
      for (const frame of rx.receive(a.cell)) {
        const want = frames[emitted.length];
        if (!want || frame.length !== want.length ||
            frame.some((b, k) => b !== want[k])) {
          prefixInvariant = false;
        }
        emitted.push(frame);
      }
    }
    return lastMs;
  };

  const first = channel.transmit(cells, 0);
  let inversions = 0, maxDisplacement = 0;
  const firstSeqs = [...new Set(first.map(a => a.seq))];
  firstSeqs.forEach((seq, rank) => {
    maxDisplacement = Math.max(maxDisplacement, Math.abs(rank - seq));
    for (let j = rank + 1; j < firstSeqs.length; j++) {
      if (firstSeqs[j] < seq) inversions++;
    }
  });
  let nowMs = feed(first);
  const firstPassDropped = channel.stats().dropped;

  let rounds = 0, retransmittedCells = 0;
  while (rounds < p.maxRounds) {
    const report = rx.nackThrough(endSeq);
    if (report.missing.length === 0) break;
    const resent = tx.handleNack(report);
    retransmittedCells += resent.length;
    rounds++;
    nowMs = Math.max(nowMs, feed(channel.transmit(resent, nowMs)));
  }
  const recoveredExact = prefixInvariant &&
    emitted.length === frames.length;
  const st = rx.stats(), ch = channel.stats();
  return Object.freeze({
    profile: p.name, seed, frames: frames.length,
    frameBytes: frames.reduce((s, f) => s + f.length, 0),
    cells: cells.length, offered: ch.offered,
    dropped: ch.dropped, firstPassDropped,
    duplicated: ch.duplicated, duplicatesDropped: st.duplicatesDropped,
    inversions, maxDisplacement,
    virtualDurationMs: Math.round(nowMs * 1000) / 1000,
    rounds, retransmittedCells,
    emittedFrames: emitted.length, prefixInvariant,
    recoveredExact, bufferedCells: st.bufferedCells,
  });
}

/** All profiles plus the pre-registered gate; the evidence manifest. */
export function runNetemExperiment({ seed = 20261217 } = {}) {
  const rows = NETEM_PROFILES.map(p => runNetemProfile(p, { seed }));
  const by = name => rows.find(row => row.profile === name);
  const gate = {
    nonBlackoutRecoveredExact: rows
      .filter(row => row.profile !== 'blackout')
      .every(row => row.recoveredExact),
    prefixInvariantEverywhere: rows.every(row => row.prefixInvariant),
    blackoutFailsClosed: by('blackout').recoveredExact === false &&
      by('blackout').emittedFrames === 0,
    impairmentMeasured: by('lossy').firstPassDropped > 0 &&
      by('lossy').duplicated > 0 &&
      by('jitter-reorder').inversions > 0 &&
      by('harsh').firstPassDropped > 0,
    bandwidthConstrainsDuration:
      by('constrained').virtualDurationMs >
        4 * by('clean').virtualDurationMs,
  };
  gate.pass = Object.values(gate).every(Boolean);
  return Object.freeze({
    kind: 'zion-netem-impairment-manifest', version: 1, seed,
    scope: 'deterministic virtual-time emulation only; not a real ' +
      'public network; external 72h canary remains a Lucas gate',
    profiles: rows, gate: Object.freeze(gate),
  });
}
