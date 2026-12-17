// Canary 72h x fingerprinting: controlled-failure gate, local/emulated
// only (gate pre-registered on issue #198 before this code). The local
// accelerated canary (docs/canary-72h.md) proves control-plane drills
// and the shaping pipeline proves fingerprint resistance, but nothing
// ran the shaped data plane *through* controlled faults during a
// soak: a corrupt/lost/reordered cell mid-canary is exactly where a
// transport might fall back to unshaped output or deliver partially.
// This harness emulates 72 epochs (1 simulated hour each, compressed
// clock) per small class (chat/control), drives the opt-in
// epoch+codec pipeline into a per-direction reorder receiver, and
// injects deterministic faults during the soak. No hosts, no cost, no
// CA, no public bind, no default change; unwired experiment only.
// Honest limit: emulation does not prove WAN/NAT/expiry behaviour and
// does not replace the external 72h canary (Lucas-only decisions).
import {
  SHAPING, createEpochCellPipeline, createReorderReceiver, rng,
} from './traffic-shaping-experiment.js';

export const CANARY_FAULT_THRESHOLDS = Object.freeze({
  epochs: 72, // 1 simulated hour per epoch, compressed
  minEpochSuccessRate: 1, // every epoch recovers within the epoch
  minRoundTripRate: 1, // byte-exact, in order, both directions
  maxUnshapedEmissions: 0, // every wire cell exactly 4096 B, magic ok
  maxPartialOrDuplicateDeliveries: 0,
  requireAllRejectableFaultsRejected: true, // corrupt/clock/over-cap
  requireWireInvariantAcrossClasses: true, // same fault schedule
  maxBufferedCells: 64, // reorder window bound
});

const isCount = v => Number.isSafeInteger(v) && v >= 0;
const ratio = (ok, attempts) =>
  isCount(ok) && isCount(attempts) && attempts > 0 && ok <= attempts
    ? ok / attempts : null;

// Pure, fail-closed evaluator (same shape as src/canary-criteria.js):
// a missing or malformed metric is a failed criterion, never a pass.
export function evaluateCanaryFaultGate(metrics = {},
  thresholds = CANARY_FAULT_THRESHOLDS) {
  const t = { ...CANARY_FAULT_THRESHOLDS, ...thresholds };
  const epochSuccessRate = ratio(metrics.epochsOk, metrics.epochs);
  const roundTripRate = ratio(metrics.framesDeliveredExact,
    metrics.framesSent);
  const checks = {
    epochSuccessRate: epochSuccessRate !== null &&
      metrics.epochs >= t.epochs &&
      epochSuccessRate >= t.minEpochSuccessRate,
    roundTripExact: roundTripRate !== null &&
      roundTripRate >= t.minRoundTripRate,
    zeroUnshapedEmissions: isCount(metrics.unshapedEmissions) &&
      metrics.unshapedEmissions <= t.maxUnshapedEmissions,
    zeroPartialOrDuplicateDeliveries:
      isCount(metrics.partialOrDuplicateDeliveries) &&
      metrics.partialOrDuplicateDeliveries <=
        t.maxPartialOrDuplicateDeliveries,
    rejectableFaultsRejected: !t.requireAllRejectableFaultsRejected ||
      (isCount(metrics.rejectableFaultsInjected) &&
        metrics.rejectableFaultsInjected > 0 &&
        metrics.rejectableFaultsRejected ===
          metrics.rejectableFaultsInjected),
    wireInvariantAcrossClasses: !t.requireWireInvariantAcrossClasses ||
      metrics.wireInvariantAcrossClasses === true,
    bufferedWithinWindow: isCount(metrics.maxBufferedCells) &&
      metrics.maxBufferedCells <= t.maxBufferedCells,
    duplicatesDroppedExact: isCount(metrics.duplicatesSent) &&
      metrics.duplicatesDropped === metrics.duplicatesSent,
  };
  return Object.freeze({
    pass: Object.values(checks).every(Boolean),
    checks: Object.freeze(checks),
    thresholds: Object.freeze(t),
    measured: Object.freeze({
      epochSuccessRate, roundTripRate,
      unshapedEmissions: metrics.unshapedEmissions ?? null,
      partialOrDuplicateDeliveries:
        metrics.partialOrDuplicateDeliveries ?? null,
      maxBufferedCells: metrics.maxBufferedCells ?? null,
    }),
  });
}

const isDataCell = c => (c.cell[3] & 1) === 0;
const exactPrefix = (got, want) => {
  let n = 0;
  while (n < got.length && n < want.length &&
    got[n].length === want[n].length &&
    got[n].every((b, k) => b === want[n][k])) n++;
  return n;
};

// One class soak. Fault schedule depends only on epoch/cell index, so
// chat and control face identical observable fault counts; payload
// sizes differ by class, wire must not.
function runClassSoak(kind, { epochs, seed }) {
  const tx = createEpochCellPipeline({ enabled: true, kind, seed });
  // Receiver seeds mirror the pipeline's per-direction codec seeds.
  const rx = [0, 1].map(dir => createReorderReceiver({
    enabled: true, seed: seed ^ (0x9e37 + dir) }));
  const r = rng(seed ^ 0xfa017);
  const want = [[], []], got = [[], []];
  const m = {
    epochs, epochsOk: 0, framesSent: 0, unshapedEmissions: 0,
    partialOrDuplicateDeliveries: 0, rejectableFaultsInjected: 0,
    rejectableFaultsRejected: 0, duplicatesSent: 0, lossFaults: 0,
    corruptFaults: 0, wireBytesPerEpoch: [],
  };
  for (let epoch = 0; epoch < epochs; epoch++) {
    // Send just after a burst boundary; advance one cycle so this
    // epoch's frames ride the next burst (latency gate lives in the
    // pipeline experiment; here recovery within the epoch is gated).
    const tSend = tx.phaseMs + epoch * 20_000 + 100;
    for (const dir of [0, 1]) {
      for (let j = 0; j < 3; j++) {
        const size = kind === 'chat'
          ? 2400 + Math.floor(r() * 1200)
          : 60 + Math.floor(r() * 120);
        const payload = Uint8Array.from({ length: size },
          (_, k) => (epoch * 31 + dir * 17 + j * 7 + k) & 0xff);
        tx.send({ tMs: tSend + dir * 3 + j, dir, payload });
        want[dir].push(payload);
        m.framesSent++;
      }
    }
    const { cells, wireBytes } = tx.advance(
      tx.phaseMs + epoch * 20_000 + 10_000);
    m.wireBytesPerEpoch.push(wireBytes);
    for (const c of cells) {
      if (c.cell.length !== SHAPING.cellBytes ||
        c.cell[0] !== 0x5a || c.cell[1] !== 0x43) m.unshapedEmissions++;
    }
    // Fault 1 (every 6th epoch): corrupt copy of a data cell must be
    // rejected with no delivery and no state change; the clean cell
    // still delivers below (emulated retransmission of the original).
    if (epoch % 6 === 3) {
      const target = cells.find(c => c.dir === 0 && isDataCell(c));
      if (target) {
        const bad = Uint8Array.from(target.cell); bad[100] ^= 1;
        m.rejectableFaultsInjected++; m.corruptFaults++;
        try { rx[0].receive(bad); } catch { m.rejectableFaultsRejected++; }
      }
    }
    // Fault 2 (every 8th epoch): withhold dir-0's first data cell
    // (loss). Later cells buffer; no dir-0 frame of this epoch may
    // deliver past the gap. Retransmission after the batch recovers.
    let withheld = null;
    let batch = cells;
    if (epoch % 8 === 5) {
      const idx = cells.findIndex(c => c.dir === 0 && isDataCell(c));
      if (idx >= 0) {
        withheld = cells[idx];
        batch = cells.filter((_, i) => i !== idx);
        m.lossFaults++;
      }
    }
    // Fault 3: reorder within each direction (reverse blocks of 8)
    // plus exact duplicates of every 11th observable cell.
    const wire = [];
    for (const dir of [0, 1]) {
      const mine = batch.filter(c => c.dir === dir);
      for (let i = 0; i < mine.length; i += 8) {
        wire.push(...mine.slice(i, i + 8).reverse());
      }
    }
    const observable = [];
    const duplicatedDir = new Set();
    wire.forEach((c, i) => {
      observable.push(c);
      if (i % 11 === 0) observable.push(c); // cover dup: passes as cover
      // Exactly one data-cell duplicate per direction per epoch
      // (class-invariant count): must be dropped, never redelivered.
      if (isDataCell(c) && !duplicatedDir.has(c.dir)) {
        duplicatedDir.add(c.dir);
        observable.push(c);
        m.duplicatesSent++;
      }
    });
    for (const c of observable) got[c.dir].push(...rx[c.dir].receive(c.cell));
    if (withheld) {
      // Stall check: dir-0 delivery must not have passed the gap.
      if (exactPrefix(got[0], want[0]) >= want[0].length) {
        m.partialOrDuplicateDeliveries++;
      }
      got[0].push(...rx[0].receive(withheld.cell)); // retransmission
    }
    const exact = [0, 1].map(dir => exactPrefix(got[dir], want[dir]));
    m.partialOrDuplicateDeliveries +=
      (got[0].length - exact[0]) + (got[1].length - exact[1]);
    if (exact[0] === want[0].length && exact[1] === want[1].length) {
      m.epochsOk++;
    }
  }
  m.framesDeliveredExact =
    exactPrefix(got[0], want[0]) + exactPrefix(got[1], want[1]);
  m.duplicatesDropped =
    rx[0].stats().duplicatesDropped + rx[1].stats().duplicatesDropped;
  m.maxBufferedCells =
    Math.max(rx[0].stats().maxBuffered, rx[1].stats().maxBuffered);
  m.bufferedAtEnd =
    rx[0].stats().bufferedCells + rx[1].stats().bufferedCells;
  return m;
}

// Sender-side rejectable faults on a throwaway pipeline, so the soak
// state is never poisoned: non-monotonic clock, invalid frame and
// over-cap queue must throw atomically (nothing queued, no fallback).
function probeSenderFaults() {
  const tx = createEpochCellPipeline({
    enabled: true, kind: 'chat', seed: 99, maxQueuedBytes: 200 });
  tx.send({ tMs: 1000, dir: 0, payload: new Uint8Array(100) });
  const before = tx.queued();
  let injected = 0, rejected = 0;
  for (const frame of [
    { tMs: 999, dir: 0, payload: new Uint8Array(1) }, // clock backwards
    { tMs: 1001, dir: 2, payload: new Uint8Array(1) }, // invalid dir
    { tMs: 1001, dir: 0, payload: new Uint8Array(0) }, // empty payload
    { tMs: 1001, dir: 0, payload: new Uint8Array(150) }, // over cap
  ]) {
    injected++;
    try { tx.send(frame); } catch { rejected++; }
  }
  const after = tx.queued();
  return { injected, rejected,
    stateUnchanged: before.frames === after.frames &&
      before.bytes === after.bytes };
}

export function runCanaryFaultExperiment({ epochs = 72, seed = 20261217 } = {}) {
  const perClass = {
    chat: runClassSoak('chat', { epochs, seed }),
    control: runClassSoak('control', { epochs, seed }),
  };
  const sender = probeSenderFaults();
  const sum = key => perClass.chat[key] + perClass.control[key];
  const metrics = {
    epochs: epochs * 2,
    epochsOk: sum('epochsOk'),
    framesSent: sum('framesSent'),
    framesDeliveredExact: sum('framesDeliveredExact'),
    unshapedEmissions: sum('unshapedEmissions'),
    partialOrDuplicateDeliveries: sum('partialOrDuplicateDeliveries'),
    rejectableFaultsInjected: sum('rejectableFaultsInjected') +
      sender.injected,
    rejectableFaultsRejected: sum('rejectableFaultsRejected') +
      sender.rejected,
    duplicatesSent: sum('duplicatesSent'),
    duplicatesDropped: sum('duplicatesDropped'),
    maxBufferedCells: Math.max(perClass.chat.maxBufferedCells,
      perClass.control.maxBufferedCells),
    wireInvariantAcrossClasses:
      perClass.chat.wireBytesPerEpoch.length === epochs &&
      perClass.chat.wireBytesPerEpoch.every((w, i) =>
        w === perClass.control.wireBytesPerEpoch[i]) &&
      sender.stateUnchanged &&
      perClass.chat.bufferedAtEnd === 0 &&
      perClass.control.bufferedAtEnd === 0,
  };
  return { perClass, sender, metrics,
    gate: evaluateCanaryFaultGate(metrics) };
}
