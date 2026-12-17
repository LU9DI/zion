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
//
// Opt-in nackThrough wiring (flag nackThroughRecovery, default off):
// with the flag off the loss fault and every metric are exactly as
// before (first data cell withheld, direct emulated retransmission).
// With it on, the loss fault withholds the epoch's tail data cells
// instead -- plain nack() is blind to that (#223) -- the sender side
// retains emitted data cells (createRetransmitSender), and recovery
// runs only through receiver nackThrough(epochEndSeq) rounds into
// sender handleNack(), byte-exact within the epoch. No wire/default
// change either way; the epoch-end announcement is harness-local
// (transport/auth of a real announcement stays out of slice, and a
// forged endSeq probe must fail closed at the sender).
import {
  RETRANSMIT, SHAPING, createEpochCellPipeline, createReorderReceiver,
  createRetransmitSender, rng,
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
    // Only binds when the opt-in flag was on; a flagged run with
    // missing tail-loss metrics fails closed, never passes by omission.
    tailLossRecovery: metrics.nackThroughRecovery !== true ||
      (isCount(metrics.tailLossFaults) && metrics.tailLossFaults > 0 &&
        metrics.tailLossRecoveredEpochs === metrics.tailLossFaults &&
        metrics.nackBlindTailLoss === metrics.tailLossFaults &&
        isCount(metrics.nackThroughRounds) &&
        metrics.nackThroughRounds >= metrics.tailLossFaults &&
        isCount(metrics.tailCellsWithheld) &&
        metrics.tailCellsWithheld >= metrics.tailLossFaults &&
        isCount(metrics.retransmittedCells) &&
        metrics.retransmittedCells >= metrics.tailCellsWithheld &&
        metrics.tailLossViolations === 0),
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
const seqOf = cell =>
  new DataView(cell.buffer, cell.byteOffset, cell.byteLength).getUint32(4);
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
function runClassSoak(kind, { epochs, seed, nackThroughRecovery }) {
  const tx = createEpochCellPipeline({ enabled: true, kind, seed });
  // Sender retention exists only behind the opt-in flag; flag off
  // retains nothing and keeps the original emulated retransmission.
  const retransmit = nackThroughRecovery
    ? [0, 1].map(() => createRetransmitSender({
        enabled: true, maxRetainedCells: 256 }))
    : null;
  const lastDataSeq = [null, null];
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
    tailLossFaults: 0, tailCellsWithheld: 0,
    tailLossRecoveredEpochs: 0, nackBlindTailLoss: 0,
    nackThroughRounds: 0, retransmittedCells: 0, tailLossViolations: 0,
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
      if (retransmit && isDataCell(c)) {
        retransmit[c.dir].record(c.cell);
        lastDataSeq[c.dir] = Math.max(lastDataSeq[c.dir] ?? 0, seqOf(c.cell));
      }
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
    // Fault 2 (every 8th epoch): withhold dir-0 data cell(s) (loss).
    // Flag off: the first data cell; later cells buffer and no dir-0
    // frame of this epoch may deliver past the gap. Flag on: the
    // epoch's tail data cells (up to 2), so nothing is buffered past
    // the gap and plain nack() is blind -- recovery below must go
    // through nackThrough(epochEndSeq) or not happen at all.
    let withheld = null;
    let tailWithheld = [];
    let tailEndSeq = null;
    let batch = cells;
    if (epoch % 8 === 5 && nackThroughRecovery) {
      const data0 = cells.filter(c => c.dir === 0 && isDataCell(c));
      tailWithheld = data0.slice(-2);
      if (tailWithheld.length > 0) {
        tailEndSeq = Math.max(...tailWithheld.map(c => seqOf(c.cell)));
        batch = cells.filter(c => !tailWithheld.includes(c));
        m.lossFaults++;
        m.tailLossFaults++;
        m.tailCellsWithheld += tailWithheld.length;
      }
    } else if (epoch % 8 === 5) {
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
    if (tailWithheld.length > 0) {
      // Stall + blindness checks: delivery stopped at the tail gap
      // and plain nack() cannot see it (nothing buffered past it).
      if (exactPrefix(got[0], want[0]) >= want[0].length) {
        m.partialOrDuplicateDeliveries++;
      }
      if (rx[0].nack().missing.length === 0) m.nackBlindTailLoss++;
      else m.tailLossViolations++;
      // Epoch-end announcement drives bounded recovery rounds; the
      // withheld cells themselves are never handed back directly.
      let rounds = 0;
      while (rounds < 8) {
        const nack = rx[0].nackThrough(tailEndSeq);
        if (nack.missing.length === 0) break;
        const resent = retransmit[0].handleNack(nack);
        rounds++;
        m.nackThroughRounds++;
        m.retransmittedCells += resent.length;
        for (const cell of resent) got[0].push(...rx[0].receive(cell));
      }
      const done = rx[0].nackThrough(tailEndSeq);
      // Duplicate epoch-end after completion must be idempotent.
      const dup = rx[0].nackThrough(tailEndSeq);
      if (done.missing.length === 0 && done.complete &&
          dup.missing.length === 0 && dup.complete) {
        m.tailLossRecoveredEpochs++;
      } else {
        m.tailLossViolations++;
      }
    }
    const exact = [0, 1].map(dir => exactPrefix(got[dir], want[dir]));
    m.partialOrDuplicateDeliveries +=
      (got[0].length - exact[0]) + (got[1].length - exact[1]);
    if (exact[0] === want[0].length && exact[1] === want[1].length) {
      m.epochsOk++;
    }
  }
  if (retransmit) {
    // Fail-closed probes on the recovered receiver: a forged far
    // epoch end caps at the nack bound and the sender refuses seqs
    // it never retained; a malformed endSeq throws. State unchanged.
    const before = rx[0].stats();
    const forged = rx[0].nackThrough((lastDataSeq[0] + 100_000) >>> 0);
    if (forged.missing.length !== RETRANSMIT.maxNackCells ||
        forged.complete) m.tailLossViolations++;
    m.rejectableFaultsInjected += 2;
    try { retransmit[0].handleNack(forged); } catch {
      m.rejectableFaultsRejected++;
    }
    try { rx[0].nackThrough(-1); } catch { m.rejectableFaultsRejected++; }
    if (JSON.stringify(rx[0].stats()) !== JSON.stringify(before)) {
      m.tailLossViolations++;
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

export function runCanaryFaultExperiment({ epochs = 72, seed = 20261217,
  nackThroughRecovery = false } = {}) {
  if (typeof nackThroughRecovery !== 'boolean') {
    throw new Error('canary fault gate: nackThroughRecovery must be ' +
      'boolean, refusing ambiguous flag');
  }
  const perClass = {
    chat: runClassSoak('chat', { epochs, seed, nackThroughRecovery }),
    control: runClassSoak('control', { epochs, seed, nackThroughRecovery }),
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
    nackThroughRecovery,
    tailLossFaults: sum('tailLossFaults'),
    tailCellsWithheld: sum('tailCellsWithheld'),
    tailLossRecoveredEpochs: sum('tailLossRecoveredEpochs'),
    nackBlindTailLoss: sum('nackBlindTailLoss'),
    nackThroughRounds: sum('nackThroughRounds'),
    retransmittedCells: sum('retransmittedCells'),
    tailLossViolations: sum('tailLossViolations'),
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
