// Traffic-fingerprinting experiment (opt-in, synthetic, loopback-only).
//
// Pre-registered gate (issue #198, comment 7791220905, frozen before this
// code existed): a passive classifier seeing only frame size, direction
// and inter-arrival time distinguishes chat / bulk / control traces with
// baseline accuracy > 85%; with opt-in padding + cadence shaping accuracy
// must fall to <= 45% (chance = 33%) while bulk byte overhead stays
// <= 12%. Relay-first / fail-closed paths are untouched: this module is
// a pure measurement harness, not wired into peer-relay or transport.
//
// Defense measured ("shaped" mode): constant-rate shaping. Payload is
// split/padded into fixed CELL_BYTES cells (last bulk cell padded, so
// bulk overhead is only cell quantization + header), emitted one cell
// per direction per fixed CADENCE_MS slot for a fixed session window,
// with cover cells filling idle slots. That makes size, direction and
// inter-arrival distributions class-independent by construction. The
// honest cost, reported by runExperiment, is cover traffic: chat and
// control pay orders of magnitude more bytes and fixed-window latency.
// That is why shaping is opt-in only and never a default.

export const SHAPING = Object.freeze({
  cellBytes: 4096,
  headerBytes: 16,
  cadenceMs: 100,
  slots: 120, // fixed 12s session window, both directions
  jitterMs: 5,
});
export const CLASSES = Object.freeze(['chat', 'bulk', 'control']);
export const GATE = Object.freeze({
  baselineMinAccuracy: 0.85,
  shapedMaxAccuracy: 0.45,
  bulkMaxOverhead: 0.12,
});

// Deterministic PRNG (mulberry32) so results reproduce exactly.
export function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const between = (r, lo, hi) => lo + r() * (hi - lo);

// One synthetic session trace: [{tMs, dir: 0|1, bytes}], sorted by time.
export function generateTrace(kind, seed) {
  const r = rng(seed);
  const frames = [];
  if (kind === 'chat') {
    let t = 0, dir = r() < 0.5 ? 0 : 1;
    const n = Math.round(between(r, 14, 30));
    for (let i = 0; i < n; i++) {
      t += between(r, 300, 3000);
      if (r() < 0.75) dir = 1 - dir;
      frames.push({ tMs: t, dir, bytes: Math.round(between(r, 60, 600)) });
    }
  } else if (kind === 'bulk') {
    let t = 0;
    const dir = r() < 0.5 ? 0 : 1;
    const n = Math.round(between(r, 10, 16)); // ~80-500KB total, fits window
    for (let i = 0; i < n; i++) {
      t += between(r, 5, 40);
      const d = r() < 0.9 ? dir : 1 - dir;
      frames.push({ tMs: t, dir: d, bytes: Math.round(between(r, 8192, d === dir ? 32768 : 512)) });
    }
  } else if (kind === 'control') {
    const period = between(r, 900, 1100);
    const n = Math.round(between(r, 10, 14));
    for (let i = 0; i < n; i++) {
      frames.push({ tMs: i * period + between(r, -30, 30), dir: i % 2, bytes: Math.round(between(r, 32, 128)) });
    }
  } else throw new Error(`unknown class ${kind}`);
  return frames.sort((a, b) => a.tMs - b.tMs);
}

// Opt-in shaping transform. Returns shaped frames; payload capacity per
// direction is slots * (cellBytes - headerBytes). Throws (fail-closed)
// rather than silently truncating payload that exceeds the window.
export function shapeTrace(frames, seed, { slots: baseSlots = SHAPING.slots, maxSlots = 480 } = {}) {
  const { cellBytes, headerBytes, cadenceMs, jitterMs } = SHAPING;
  const perSlot = cellBytes - headerBytes;
  const needed = Math.max(baseSlots, ...[0, 1].map(dir =>
    Math.ceil(frames.filter(f => f.dir === dir).reduce((s, f) => s + f.bytes, 0) / perSlot)));
  // Fail-closed cap: never silently truncate; an over-cap payload is an
  // error the caller must surface, not a shorter (leaking) trace.
  if (needed > maxSlots) throw new Error(`payload needs ${needed} slots, cap is ${maxSlots}`);
  const slots = needed;
  const r = rng(seed ^ 0x9e3779b9);
  const start = between(r, 0, cadenceMs);
  const out = [];
  for (let slot = 0; slot < slots; slot++) {
    for (const dir of [0, 1]) {
      out.push({ tMs: start + slot * cadenceMs + between(r, -jitterMs, jitterMs), dir, bytes: cellBytes });
    }
  }
  return out.sort((a, b) => a.tMs - b.tMs);
}

// Passive features: only size / direction / inter-arrival aggregates.
export function features(frames) {
  const n = frames.length;
  const sizes = frames.map(f => f.bytes);
  const gaps = frames.slice(1).map((f, i) => f.tMs - frames[i].tMs);
  const mean = xs => xs.reduce((s, x) => s + x, 0) / Math.max(1, xs.length);
  const sd = xs => { const m = mean(xs); return Math.sqrt(mean(xs.map(x => (x - m) ** 2))); };
  return [
    Math.log10(mean(sizes)),
    Math.log10(Math.max(...sizes)),
    frames.filter(f => f.dir === 0).length / n,
    Math.log10(mean(gaps) + 1),
    sd(gaps) / (mean(gaps) + 1),
    Math.log10(n),
    Math.log10(sizes.reduce((s, x) => s + x, 0)),
  ];
}

// Nearest-centroid classifier, features z-scored on the training split.
export function trainClassifier(samples) {
  const dim = samples[0].x.length;
  const mu = Array.from({ length: dim }, (_, i) => samples.reduce((s, v) => s + v.x[i], 0) / samples.length);
  const sigma = Array.from({ length: dim }, (_, i) =>
    Math.sqrt(samples.reduce((s, v) => s + (v.x[i] - mu[i]) ** 2, 0) / samples.length) || 1);
  const centroids = {};
  for (const kind of CLASSES) {
    const rows = samples.filter(s => s.kind === kind);
    centroids[kind] = Array.from({ length: dim }, (_, i) =>
      rows.reduce((s, v) => s + (v.x[i] - mu[i]) / sigma[i], 0) / rows.length);
  }
  return x => CLASSES.reduce((best, kind) => {
    const d = centroids[kind].reduce((s, c, i) => s + (c - (x[i] - mu[i]) / sigma[i]) ** 2, 0);
    return d < best.d ? { kind, d } : best;
  }, { kind: null, d: Infinity }).kind;
}

const accuracy = (predict, samples) =>
  samples.filter(s => predict(s.x) === s.kind).length / samples.length;

// Train on seeds [base, base+trainPerClass), test on disjoint seeds.
export function runExperiment({ trainPerClass = 60, testPerClass = 100, seedBase = 1000 } = {}) {
  const build = (perClass, offset, shaped, slots) => CLASSES.flatMap((kind, ci) =>
    Array.from({ length: perClass }, (_, i) => {
      const seed = seedBase + offset + ci * 100000 + i;
      const raw = generateTrace(kind, seed);
      const frames = shaped ? shapeTrace(raw, seed, { slots }) : raw;
      return { kind, x: features(frames), rawBytes: raw.reduce((s, f) => s + f.bytes, 0),
               wireBytes: frames.reduce((s, f) => s + f.bytes, 0) };
    }));
  const result = {};
  for (const [name, shaped] of [['baseline', false], ['shaped', true]]) {
    const train = build(trainPerClass, 0, shaped);
    const test = build(testPerClass, 50000, shaped);
    const predict = trainClassifier(train);
    result[name] = {
      trainAccuracy: accuracy(predict, train),
      testAccuracy: accuracy(predict, test),
      perClass: Object.fromEntries(CLASSES.map(kind => {
        const rows = test.filter(s => s.kind === kind);
        return [kind, rows.filter(s => predict(s.x) === kind).length / rows.length];
      })),
      overhead: Object.fromEntries(CLASSES.map(kind => {
        const rows = test.filter(s => s.kind === kind);
        const raw = rows.reduce((s, v) => s + v.rawBytes, 0);
        return [kind, rows.reduce((s, v) => s + v.wireBytes, 0) / raw - 1];
      })),
    };
  }
  // Frontier sweep: smaller windows cut bulk cover overhead but the
  // window must extend to fit bulk payload, leaking class via volume.
  result.sweep = [30, 60, 120].map(slots => {
    const train = build(trainPerClass, 0, true, slots);
    const test = build(testPerClass, 50000, true, slots);
    const predict = trainClassifier(train);
    const bulk = test.filter(s => s.kind === 'bulk');
    return { slots, testAccuracy: accuracy(predict, test),
      bulkOverhead: bulk.reduce((s, v) => s + v.wireBytes, 0) / bulk.reduce((s, v) => s + v.rawBytes, 0) - 1 };
  });
  result.gate = {
    baselineAbove85: result.baseline.testAccuracy > GATE.baselineMinAccuracy,
    shapedAtMost45: result.shaped.testAccuracy <= GATE.shapedMaxAccuracy,
    bulkOverheadAtMost12: result.shaped.overhead.bulk <= GATE.bulkMaxOverhead,
  };
  result.gate.pass = Object.values(result.gate).every(Boolean);
  return result;
}

// Scoped shaping (follow-up decision branch from the #206 negative
// result): full symmetric cover hides bulk but breaks the <=12% bulk
// overhead gate, so scope constant-rate cover to the small classes
// (chat/control, whose metadata is the sensitive part) and give bulk
// padding-only treatment. Bulk then stays identifiable by design --
// that is reported, not hidden -- while chat vs control become
// class-independent. Small-class window is 16 slots (capacity
// 65,280 B/direction, >3x the worst synthetic chat direction) instead
// of 120, cutting cover wire bytes ~87% at equal confusion. Still a
// pure harness: opt-in, unwired from relay/transport, fail-closed caps.
export const SCOPED = Object.freeze({
  smallSlots: 16,
  chatMaxRecall: 0.65,
  controlMaxRecall: 0.65,
  bulkMinRecall: 0.9, // honest: bulk remains identifiable
  maxPadCells: 1024,
});

// Padding-only: aggregate payload per direction into fixed cells on the
// fixed cadence, no cover. Overhead is header + last-cell quantization
// per direction only. Fail-closed over the cell cap, never truncates.
export function padTrace(frames, seed, { maxCells = SCOPED.maxPadCells } = {}) {
  const { cellBytes, headerBytes, cadenceMs, jitterMs } = SHAPING;
  const perCell = cellBytes - headerBytes;
  const counts = [0, 1].map(dir => {
    const bytes = frames.filter(f => f.dir === dir).reduce((s, f) => s + f.bytes, 0);
    return bytes === 0 ? 0 : Math.ceil(bytes / perCell);
  });
  const total = counts[0] + counts[1];
  if (total > maxCells) throw new Error(`payload needs ${total} pad cells, cap is ${maxCells}`);
  const r = rng(seed ^ 0x51ab);
  const start = between(r, 0, cadenceMs);
  const out = [];
  for (const dir of [0, 1]) {
    for (let slot = 0; slot < counts[dir]; slot++) {
      out.push({ tMs: start + slot * cadenceMs + between(r, -jitterMs, jitterMs), dir, bytes: cellBytes });
    }
  }
  return out.sort((a, b) => a.tMs - b.tMs);
}

export function shapeScopedTrace(kind, frames, seed, { smallSlots = SCOPED.smallSlots } = {}) {
  return kind === 'bulk' ? padTrace(frames, seed) : shapeTrace(frames, seed, { slots: smallSlots });
}

export function runScopedExperiment({ trainPerClass = 60, testPerClass = 100, seedBase = 1000 } = {}) {
  const build = (perClass, offset, smallSlots) => CLASSES.flatMap((kind, ci) =>
    Array.from({ length: perClass }, (_, i) => {
      const seed = seedBase + offset + ci * 100000 + i;
      const raw = generateTrace(kind, seed);
      const frames = shapeScopedTrace(kind, raw, seed, { smallSlots });
      return { kind, x: features(frames), rawBytes: raw.reduce((s, f) => s + f.bytes, 0),
               wireBytes: frames.reduce((s, f) => s + f.bytes, 0) };
    }));
  const evaluate = smallSlots => {
    const train = build(trainPerClass, 0, smallSlots);
    const test = build(testPerClass, 50000, smallSlots);
    const predict = trainClassifier(train);
    const per = (kind, fn) => fn(test.filter(s => s.kind === kind));
    return {
      smallSlots,
      testAccuracy: accuracy(predict, test),
      perClass: Object.fromEntries(CLASSES.map(kind =>
        [kind, per(kind, rows => rows.filter(s => predict(s.x) === kind).length / rows.length)])),
      overhead: Object.fromEntries(CLASSES.map(kind =>
        [kind, per(kind, rows => rows.reduce((s, v) => s + v.wireBytes, 0) /
          rows.reduce((s, v) => s + v.rawBytes, 0) - 1)])),
      wireBytesAvg: Object.fromEntries(CLASSES.map(kind =>
        [kind, per(kind, rows => rows.reduce((s, v) => s + v.wireBytes, 0) / rows.length)])),
    };
  };
  const result = evaluate(SCOPED.smallSlots);
  result.sweep = [8, 16, 30, 120].map(slots => {
    const r = evaluate(slots);
    return { smallSlots: slots, testAccuracy: r.testAccuracy,
             chatRecall: r.perClass.chat, controlRecall: r.perClass.control,
             smallWireBytesAvg: r.wireBytesAvg.chat };
  });
  result.gate = {
    bulkOverheadAtMost12: result.overhead.bulk <= GATE.bulkMaxOverhead,
    chatRecallAtMost65: result.perClass.chat <= SCOPED.chatMaxRecall,
    controlRecallAtMost65: result.perClass.control <= SCOPED.controlMaxRecall,
    bulkRecallAtLeast90: result.perClass.bulk >= SCOPED.bulkMinRecall,
  };
  result.gate.pass = Object.values(result.gate).every(Boolean);
  return result;
}

// Duration-aware epoch cover (follow-up to the scoped result's stated
// limitation: fixed windows do not model session duration, so always-on
// cover cost scales linearly with session length). Instead of constant
// cover for the whole session, emit cover only in short scheduled
// bursts: one burstSlots burst per cycleMs, at a class-independent
// seeded phase. Real chat/control payload queues to the next burst
// (spilling to later bursts if a burst's per-direction capacity is
// exceeded, fail-closed past maxQueuedBytes). The wire pattern (burst
// count, timing, cell size) is then independent of class and of when
// inside a cycle payload arrived; the honest cost is delivery latency
// up to one cycle. Bulk is out of scope here (padding-only, declared
// identifiable in the scoped result). Pure harness, opt-in, unwired.
export const EPOCH = Object.freeze({
  durationMs: 600_000, // 10-minute session
  cycleMs: 10_000,
  burstSlots: 10, // 1s burst per 10s cycle => duty 10%
  maxQueuedBytes: 1_048_576,
  minWireReduction: 0.85, // vs always-on cover for the same duration
  chatMaxRecall: 0.65,
  controlMaxRecall: 0.65,
  maxP95LatencyMs: 11_000, // one cycle + burst duration
});

// Long-session small-class trace over durationMs.
export function generateLongTrace(kind, seed, { durationMs = EPOCH.durationMs } = {}) {
  const r = rng(seed ^ 0x10a6);
  const frames = [];
  if (kind === 'chat') {
    let t = between(r, 0, 5000), dir = r() < 0.5 ? 0 : 1;
    while (t < durationMs) {
      if (r() < 0.75) dir = 1 - dir;
      frames.push({ tMs: t, dir, bytes: Math.round(between(r, 60, 600)) });
      // Bursty: short gaps inside a conversation, long idle between.
      t += r() < 0.7 ? between(r, 300, 3000) : between(r, 20_000, 90_000);
    }
  } else if (kind === 'control') {
    const period = between(r, 900, 1100);
    for (let t = between(r, 0, period), i = 0; t < durationMs; t += period, i++) {
      frames.push({ tMs: t + between(r, -30, 30), dir: i % 2, bytes: Math.round(between(r, 32, 128)) });
    }
  } else throw new Error(`epoch cover is scoped to chat/control, not ${kind}`);
  return frames.sort((a, b) => a.tMs - b.tMs);
}

// Returns {frames (wire cells), latenciesMs (per real frame, to the
// burst that carries it)}. Burst phase is seeded but class-independent.
export function shapeEpochTrace(frames, seed, {
  durationMs = EPOCH.durationMs, cycleMs = EPOCH.cycleMs,
  burstSlots = EPOCH.burstSlots, maxQueuedBytes = EPOCH.maxQueuedBytes,
} = {}) {
  const { cellBytes, headerBytes, cadenceMs, jitterMs } = SHAPING;
  const queued = frames.reduce((s, f) => s + f.bytes, 0);
  if (queued > maxQueuedBytes) throw new Error(`queued ${queued} B, cap is ${maxQueuedBytes}`);
  const r = rng(seed ^ 0xe90c);
  const phase = between(r, 0, cycleMs);
  const capacityPerBurstDir = burstSlots * (cellBytes - headerBytes);
  // Assign each frame to the first burst at/after its arrival with
  // remaining per-direction capacity; spill forward otherwise.
  const burstUsed = new Map(); // `${burst}:${dir}` -> bytes
  const latenciesMs = frames.map(f => {
    let burst = Math.max(0, Math.ceil((f.tMs - phase) / cycleMs));
    for (;;) {
      const key = `${burst}:${f.dir}`;
      const used = burstUsed.get(key) ?? 0;
      if (used + f.bytes <= capacityPerBurstDir) { burstUsed.set(key, used + f.bytes); break; }
      burst++;
    }
    return phase + burst * cycleMs + burstSlots * cadenceMs - f.tMs;
  });
  const bursts = Math.ceil(durationMs / cycleMs);
  const out = [];
  for (let b = 0; b < bursts; b++) {
    for (let slot = 0; slot < burstSlots; slot++) {
      for (const dir of [0, 1]) {
        out.push({ tMs: phase + b * cycleMs + slot * cadenceMs + between(r, -jitterMs, jitterMs),
                   dir, bytes: cellBytes });
      }
    }
  }
  return { frames: out.sort((a, b) => a.tMs - b.tMs), latenciesMs };
}

const percentile = (xs, p) => {
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor(p * s.length))];
};

export function runEpochExperiment({ trainPerClass = 60, testPerClass = 100, seedBase = 7000 } = {}) {
  const kinds = ['chat', 'control'];
  const evaluate = (cycleMs, burstSlots) => {
    const build = (perClass, offset) => kinds.flatMap((kind, ci) =>
      Array.from({ length: perClass }, (_, i) => {
        const seed = seedBase + offset + ci * 100000 + i;
        const raw = generateLongTrace(kind, seed);
        const shaped = shapeEpochTrace(raw, seed, { cycleMs, burstSlots });
        return { kind, x: features(shaped.frames), latenciesMs: shaped.latenciesMs,
                 wireBytes: shaped.frames.reduce((s, f) => s + f.bytes, 0) };
      }));
    const train = build(trainPerClass, 0);
    const test = build(testPerClass, 50000);
    // Binary nearest-centroid on the same passive features.
    const dim = train[0].x.length;
    const mu = Array.from({ length: dim }, (_, i) => train.reduce((s, v) => s + v.x[i], 0) / train.length);
    const sigma = Array.from({ length: dim }, (_, i) =>
      Math.sqrt(train.reduce((s, v) => s + (v.x[i] - mu[i]) ** 2, 0) / train.length) || 1);
    const centroids = Object.fromEntries(kinds.map(kind => {
      const rows = train.filter(s => s.kind === kind);
      return [kind, Array.from({ length: dim }, (_, i) =>
        rows.reduce((s, v) => s + (v.x[i] - mu[i]) / sigma[i], 0) / rows.length)];
    }));
    const predict = x => kinds.reduce((best, kind) => {
      const d = centroids[kind].reduce((s, c, i) => s + (c - (x[i] - mu[i]) / sigma[i]) ** 2, 0);
      return d < best.d ? { kind, d } : best;
    }, { kind: null, d: Infinity }).kind;
    const alwaysOnWire = (EPOCH.durationMs / SHAPING.cadenceMs) * 2 * SHAPING.cellBytes;
    const wireBytesAvg = test.reduce((s, v) => s + v.wireBytes, 0) / test.length;
    const lat = test.flatMap(v => v.latenciesMs);
    return {
      cycleMs, burstSlots, duty: burstSlots * SHAPING.cadenceMs / cycleMs,
      perClass: Object.fromEntries(kinds.map(kind => {
        const rows = test.filter(s => s.kind === kind);
        return [kind, rows.filter(s => predict(s.x) === kind).length / rows.length];
      })),
      wireBytesAvg, alwaysOnWireBytes: alwaysOnWire,
      wireReduction: 1 - wireBytesAvg / alwaysOnWire,
      latencyP50Ms: percentile(lat, 0.5), latencyP95Ms: percentile(lat, 0.95),
      latencyMaxMs: Math.max(...lat),
    };
  };
  const result = evaluate(EPOCH.cycleMs, EPOCH.burstSlots);
  result.sweep = [[5000, 10], [20_000, 10], [10_000, 20]]
    .map(([c, b]) => evaluate(c, b));
  result.gate = {
    wireReductionAtLeast85: result.wireReduction >= EPOCH.minWireReduction,
    chatRecallAtMost65: result.perClass.chat <= EPOCH.chatMaxRecall,
    controlRecallAtMost65: result.perClass.control <= EPOCH.controlMaxRecall,
    p95LatencyAtMostCyclePlusBurst: result.latencyP95Ms <= EPOCH.maxP95LatencyMs,
  };
  result.gate.pass = Object.values(result.gate).every(Boolean);
  return result;
}

// Opt-in fail-closed wiring adapter (gate pre-registered on issue #198
// before this code): the scoped result above is a measurement harness;
// this is the smallest wiring-ready surface a transport could call,
// without wiring it into relay/transport or changing any default.
// enabled=false is an exact passthrough (zero cells, frame unchanged).
// enabled=true never falls back to unshaped output: unknown class,
// invalid frame, or over-cap payload throws atomically (nothing queued,
// nothing emitted) so a caller cannot leak by catching and continuing.
// Chat/control flush is exactly smallSlots x 2 directions fixed cells
// (payload size does not expand the window); bulk flush is padding-only.
export const WIRING = Object.freeze({
  smallWireBytes: SCOPED.smallSlots * 2 * SHAPING.cellBytes, // 131072
  maxQueuedFrames: 4096,
});
export function createScopedShaper({ enabled = false, kind, seed = 1,
  smallSlots = SCOPED.smallSlots, maxPadCells = SCOPED.maxPadCells } = {}) {
  if (enabled && !CLASSES.includes(kind)) {
    throw new Error(`scoped shaping: unknown class ${kind}, refusing unshaped fallback`);
  }
  if (!Number.isInteger(smallSlots) || smallSlots <= 0) throw new Error('smallSlots must be a positive integer');
  const perCell = SHAPING.cellBytes - SHAPING.headerBytes;
  const smallCapacityPerDir = smallSlots * perCell;
  let queue = [];
  const queuedBytes = dir => queue.filter(f => f.dir === dir).reduce((s, f) => s + f.bytes, 0);
  return Object.freeze({
    enabled: Boolean(enabled),
    kind,
    enqueue(frame) {
      if (!enabled) return [frame]; // exact passthrough, no cells
      const valid = frame && (frame.dir === 0 || frame.dir === 1) &&
        Number.isInteger(frame.bytes) && frame.bytes > 0 &&
        Number.isFinite(frame.tMs); // relative tMs may be negative (control jitter)
      if (!valid) throw new Error('scoped shaping: invalid frame, refusing unshaped fallback');
      if (queue.length >= WIRING.maxQueuedFrames) throw new Error(`queued frames cap is ${WIRING.maxQueuedFrames}`);
      if (kind === 'bulk') {
        const cells = [0, 1].map(dir => {
          const bytes = queuedBytes(dir) + (frame.dir === dir ? frame.bytes : 0);
          return bytes === 0 ? 0 : Math.ceil(bytes / perCell);
        });
        if (cells[0] + cells[1] > maxPadCells) {
          throw new Error(`payload needs ${cells[0] + cells[1]} pad cells, cap is ${maxPadCells}`);
        }
      } else if (queuedBytes(frame.dir) + frame.bytes > smallCapacityPerDir) {
        throw new Error(`payload exceeds ${smallCapacityPerDir} B/direction window, cap is ${smallCapacityPerDir}`);
      }
      queue.push({ tMs: frame.tMs, dir: frame.dir, bytes: frame.bytes });
      return []; // queued; wire cells only on flush, never partial
    },
    flush() {
      if (!enabled) return { cells: [], wireBytes: 0, payloadBytes: 0, overhead: 0 };
      const frames = queue;
      queue = [];
      const cells = kind === 'bulk'
        ? padTrace(frames, seed, { maxCells: maxPadCells })
        : shapeTrace(frames, seed, { slots: smallSlots, maxSlots: smallSlots });
      const payloadBytes = frames.reduce((s, f) => s + f.bytes, 0);
      const wireBytes = cells.reduce((s, f) => s + f.bytes, 0);
      return { cells, wireBytes, payloadBytes,
               overhead: payloadBytes === 0 ? 0 : wireBytes / payloadBytes - 1 };
    },
    queued() { return { frames: queue.length, bytes: queuedBytes(0) + queuedBytes(1) }; },
  });
}

// Deterministic wiring measurement over the same synthetic traces:
// disabled identity, small-class exact wire, bulk overhead vs gate.
export function runWiringExperiment({ perClass = 100, seedBase = 1000 } = {}) {
  const out = {};
  for (const [ci, kind] of CLASSES.entries()) {
    let payload = 0, wire = 0, passthrough = 0, frames = 0;
    for (let i = 0; i < perClass; i++) {
      const seed = seedBase + 50000 + ci * 100000 + i;
      const raw = generateTrace(kind, seed);
      const off = createScopedShaper({ enabled: false, kind, seed });
      for (const f of raw) { if (off.enqueue(f)[0] === f) passthrough++; frames++; }
      const on = createScopedShaper({ enabled: true, kind, seed });
      for (const f of raw) on.enqueue(f);
      const r = on.flush();
      payload += r.payloadBytes; wire += r.wireBytes;
    }
    out[kind] = { payloadBytes: payload, wireBytes: wire,
      wireBytesAvg: wire / perClass, overhead: wire / payload - 1,
      passthroughRate: passthrough / frames };
  }
  out.gate = {
    disabledPassthroughExact: CLASSES.every(k => out[k].passthroughRate === 1),
    smallWireExact: out.chat.wireBytesAvg === WIRING.smallWireBytes &&
      out.control.wireBytesAvg === WIRING.smallWireBytes,
    bulkOverheadAtMost12: out.bulk.overhead <= GATE.bulkMaxOverhead,
  };
  out.gate.pass = Object.values(out.gate).every(Boolean);
  return out;
}

// Opt-in fail-closed epoch-cover adapter: the epoch result above is a
// trace harness; this is the stateful surface a transport could drive
// with a clock, without wiring it into relay/transport or changing any
// default. Disabled is exact passthrough. Enabled (chat/control only;
// bulk stays padding-only via createScopedShaper) queues payload and
// emits fixed cells only inside scheduled bursts -- cover cells are
// emitted on advance() even with an empty queue, so wire cost is a
// function of session length, never of payload. Invalid frame, bulk,
// or over-cap queue throws atomically: nothing queued, nothing
// emitted, no unshaped fallback. Frames arriving for an already
// emitted burst, or spilling past a burst's per-direction capacity,
// are assigned to the next burst with room (latency grows, wire does
// not). Delivery is reported per frame with its added latency.
export function createEpochShaper({ enabled = false, kind, seed = 1,
  cycleMs = EPOCH.cycleMs, burstSlots = EPOCH.burstSlots,
  maxQueuedBytes = EPOCH.maxQueuedBytes } = {}) {
  if (enabled && kind !== 'chat' && kind !== 'control') {
    throw new Error(`epoch cover: class ${kind} out of scope (chat/control only), refusing unshaped fallback`);
  }
  if (!Number.isInteger(cycleMs) || cycleMs <= 0) throw new Error('cycleMs must be a positive integer');
  if (!Number.isInteger(burstSlots) || burstSlots <= 0) throw new Error('burstSlots must be a positive integer');
  if (burstSlots * SHAPING.cadenceMs > cycleMs) throw new Error('burst longer than cycle');
  const r = rng(seed ^ 0xe90c);
  const phase = between(r, 0, cycleMs); // seeded, class-independent
  const capacityPerBurstDir = burstSlots * (SHAPING.cellBytes - SHAPING.headerBytes);
  let queue = []; // {tMs, dir, bytes, burst}
  const burstUsed = new Map(); // `${burst}:${dir}` -> bytes
  let nextBurst = 0;
  const queuedBytes = () => queue.reduce((s, f) => s + f.bytes, 0);
  return Object.freeze({
    enabled: Boolean(enabled),
    kind,
    phaseMs: phase,
    enqueue(frame) {
      if (!enabled) return [frame]; // exact passthrough, no cells
      const valid = frame && (frame.dir === 0 || frame.dir === 1) &&
        Number.isInteger(frame.bytes) && frame.bytes > 0 &&
        Number.isFinite(frame.tMs);
      if (!valid) throw new Error('epoch cover: invalid frame, refusing unshaped fallback');
      if (frame.bytes > capacityPerBurstDir) {
        throw new Error(`frame ${frame.bytes} B exceeds per-burst capacity, cap is ${capacityPerBurstDir}`);
      }
      if (queue.length >= WIRING.maxQueuedFrames) throw new Error(`queued frames cap is ${WIRING.maxQueuedFrames}`);
      if (queuedBytes() + frame.bytes > maxQueuedBytes) {
        throw new Error(`queued ${queuedBytes() + frame.bytes} B, cap is ${maxQueuedBytes}`);
      }
      let burst = Math.max(nextBurst, Math.ceil((frame.tMs - phase) / cycleMs), 0);
      for (;;) {
        const key = `${burst}:${frame.dir}`;
        const used = burstUsed.get(key) ?? 0;
        if (used + frame.bytes <= capacityPerBurstDir) { burstUsed.set(key, used + frame.bytes); break; }
        burst++;
      }
      queue.push({ tMs: frame.tMs, dir: frame.dir, bytes: frame.bytes, burst });
      return []; // queued; wire cells only inside bursts on advance()
    },
    // Emit every burst starting at or before nowMs. Returns fixed
    // cells plus the real frames those bursts carry, with latency to
    // burst end. Calling with an earlier nowMs emits nothing.
    advance(nowMs) {
      if (!enabled) return { cells: [], delivered: [], wireBytes: 0 };
      if (!Number.isFinite(nowMs)) throw new Error('epoch cover: invalid clock, refusing unshaped fallback');
      const cells = [], delivered = [];
      while (phase + nextBurst * cycleMs <= nowMs) {
        const burstStart = phase + nextBurst * cycleMs;
        for (let slot = 0; slot < burstSlots; slot++) {
          for (const dir of [0, 1]) {
            cells.push({ tMs: burstStart + slot * SHAPING.cadenceMs +
              between(r, -SHAPING.jitterMs, SHAPING.jitterMs),
              dir, bytes: SHAPING.cellBytes });
          }
        }
        const burstEnd = burstStart + burstSlots * SHAPING.cadenceMs;
        for (const f of queue.filter(q => q.burst === nextBurst)) {
          delivered.push({ frame: { tMs: f.tMs, dir: f.dir, bytes: f.bytes },
                           latencyMs: burstEnd - f.tMs });
        }
        queue = queue.filter(q => q.burst !== nextBurst);
        nextBurst++;
      }
      cells.sort((a, b) => a.tMs - b.tMs);
      return { cells, delivered, wireBytes: cells.length * SHAPING.cellBytes };
    },
    queued() { return { frames: queue.length, bytes: queuedBytes() }; },
  });
}

// Deterministic epoch-wiring measurement over the long traces: drive
// the adapter with a clock for a full session and check the epoch
// gate (wire reduction, p95 latency) through the stateful surface,
// plus disabled identity and complete delivery.
export function runEpochWiringExperiment({ perClass = 100, seedBase = 7000 } = {}) {
  const out = {};
  for (const [ci, kind] of ['chat', 'control'].entries()) {
    let wire = 0, passthrough = 0, frames = 0, delivered = 0;
    const lat = [];
    for (let i = 0; i < perClass; i++) {
      const seed = seedBase + 50000 + ci * 100000 + i;
      const raw = generateLongTrace(kind, seed);
      const off = createEpochShaper({ enabled: false, kind, seed });
      for (const f of raw) { if (off.enqueue(f)[0] === f) passthrough++; frames++; }
      const on = createEpochShaper({ enabled: true, kind, seed });
      for (const f of raw) on.enqueue(f);
      // Advance past session end + one cycle so spilled frames deliver.
      const r = on.advance(EPOCH.durationMs + EPOCH.cycleMs);
      wire += r.wireBytes; delivered += r.delivered.length;
      lat.push(...r.delivered.map(d => d.latencyMs));
    }
    out[kind] = { wireBytesAvg: wire / perClass,
      passthroughRate: passthrough / frames,
      deliveredRate: delivered / frames,
      latencyP50Ms: percentile(lat, 0.5), latencyP95Ms: percentile(lat, 0.95),
      latencyMaxMs: Math.max(...lat) };
  }
  const alwaysOnWire = (EPOCH.durationMs / SHAPING.cadenceMs) * 2 * SHAPING.cellBytes;
  out.wireReduction = 1 - ((out.chat.wireBytesAvg + out.control.wireBytesAvg) / 2) / alwaysOnWire;
  out.gate = {
    disabledPassthroughExact: out.chat.passthroughRate === 1 && out.control.passthroughRate === 1,
    wireReductionAtLeast85: out.wireReduction >= EPOCH.minWireReduction,
    p95LatencyAtMostCyclePlusBurst:
      out.chat.latencyP95Ms <= EPOCH.maxP95LatencyMs &&
      out.control.latencyP95Ms <= EPOCH.maxP95LatencyMs,
    allDelivered: out.chat.deliveredRate === 1 && out.control.deliveredRate === 1,
  };
  out.gate.pass = Object.values(out.gate).every(Boolean);
  return out;
}

// Opt-in fail-closed cell codec: the shaping adapters above emit
// synthetic {tMs,dir,bytes} cells; a transport also needs real payload
// bytes framed into fixed cells and reassembled at the receiver. This
// is that framing layer only -- unwired, no default change, no crypto
// claim (padding is seeded filler; confidentiality/authenticity still
// belong to the transport's encryption, and CRC-16 detects corruption,
// it does not authenticate). Frames are length-prefixed (u32BE) into a
// contiguous stream packed across cells, so bulk overhead is header +
// final-cell quantization only, never per-frame quantization. Header
// is SHAPING.headerBytes (16): magic 'ZC', version, flags (bit0
// cover), cell seq u32BE, streamBytes u16BE, reserved u16BE,
// payloadLen u16BE, CRC-16/CCITT over the whole cell with the CRC
// field zeroed (padding flips are caught too). Data cells must arrive
// in seq order (first cell sets the base); cover cells carry no seq
// obligation. Gate pre-registered before measuring: disabled = exact
// passthrough; enabled round-trip byte-exact for frame sizes
// 1 B..256 KiB incl. cell boundaries, frames split across cells and
// interleaved cover; every wire cell exactly 4096 B (cover
// indistinguishable by size); overhead <=1% for >=1 MiB of payload
// (derived bound: header 16/4080=0.39% + worst final-cell waste
// 4080/1MiB=0.39% < 1% guaranteed, not tuned to the sample; smaller
// payloads are reported, not gated);
// any single-bit flip, truncation, duplicate/gap cell seq, or
// malformed header throws with no partial delivery and decoder state
// unchanged.
export const CODEC = Object.freeze({
  version: 1,
  capacityBytes: SHAPING.cellBytes - SHAPING.headerBytes, // 4080
  maxFrameBytes: 1024 * 1024,
  maxBufferedBytes: 4 * 1024 * 1024,
  bulkMinBytes: 1024 * 1024,
  bulkMaxOverhead: 0.01,
});
const crc16 = bytes => {
  let crc = 0xffff;
  for (const b of bytes) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc;
};
export function createCellCodec({ enabled = false, seed = 1,
  maxFrameBytes = CODEC.maxFrameBytes,
  maxBufferedBytes = CODEC.maxBufferedBytes, startSeq = 0 } = {}) {
  if (!Number.isInteger(startSeq) || startSeq < 0 ||
      startSeq > 0xffffffff) {
    throw new Error('cell codec: invalid startSeq, refusing unshaped fallback');
  }
  const r = rng(seed ^ 0xce11);
  let nextCellSeq = startSeq >>> 0; // encoder; wraps modulo 2^32
  let pending = new Uint8Array(0); // encoder: stream bytes not yet in a full cell
  let expectedSeq = null;   // decoder
  let stream = new Uint8Array(0); // decoder: unparsed stream bytes
  let coverCells = 0;
  const seal = (cover, seq, chunk) => {
    const cell = new Uint8Array(SHAPING.cellBytes);
    for (let i = SHAPING.headerBytes; i < cell.length; i++) cell[i] = Math.floor(r() * 256);
    cell[0] = 0x5a; cell[1] = 0x43; cell[2] = CODEC.version; cell[3] = cover ? 1 : 0;
    const v = new DataView(cell.buffer);
    v.setUint32(4, seq); v.setUint16(8, chunk.length); v.setUint16(10, 0);
    v.setUint16(12, chunk.length);
    cell.set(chunk, SHAPING.headerBytes);
    cell[14] = 0; cell[15] = 0;
    const crc = crc16(cell);
    cell[14] = crc >> 8; cell[15] = crc & 0xff;
    return cell;
  };
  return Object.freeze({
    enabled: Boolean(enabled),
    // payloads: non-empty Uint8Array frames -> fixed cells. Atomic:
    // validation of every frame happens before any cell is emitted.
    encode(payloads) {
      if (!enabled) return payloads; // exact passthrough
      if (!Array.isArray(payloads) || payloads.length === 0 ||
          payloads.some(p => !(p instanceof Uint8Array) || p.length === 0)) {
        throw new Error('cell codec: frames must be non-empty Uint8Arrays, refusing unshaped fallback');
      }
      if (payloads.some(p => p.length > maxFrameBytes)) {
        throw new Error(`frame over cap is ${maxFrameBytes} B, refusing unshaped fallback`);
      }
      const total = payloads.reduce((s, p) => s + 4 + p.length, 0);
      const buf = new Uint8Array(pending.length + total);
      buf.set(pending);
      let off = pending.length;
      for (const p of payloads) {
        new DataView(buf.buffer).setUint32(off, p.length);
        buf.set(p, off + 4);
        off += 4 + p.length;
      }
      // Emit only full cells; the partial tail stays buffered so small
      // frames never each cost a whole cell. flush() emits the tail.
      const cells = [];
      let i = 0;
      for (; i + CODEC.capacityBytes <= buf.length; i += CODEC.capacityBytes) {
        cells.push(seal(false, nextCellSeq, buf.subarray(i, i + CODEC.capacityBytes)));
        nextCellSeq = (nextCellSeq + 1) >>> 0;
      }
      pending = buf.slice(i);
      return cells;
    },
    flush() {
      if (!enabled || pending.length === 0) return [];
      const cell = seal(false, nextCellSeq, pending);
      nextCellSeq = (nextCellSeq + 1) >>> 0;
      pending = new Uint8Array(0);
      return [cell];
    },
    pendingBytes() { return pending.length; },
    encodeCover() {
      if (!enabled) throw new Error('cell codec: cover requires enabled codec, refusing unshaped fallback');
      return seal(true, 0, new Uint8Array(0));
    },
    // Returns completed frame payloads; cover yields []. Any invalid
    // cell throws before mutating decoder state (no partial delivery).
    decode(cell) {
      if (!enabled) return [cell]; // exact passthrough
      const bad = why => new Error(`cell codec: ${why}, refusing partial delivery`);
      if (!(cell instanceof Uint8Array) || cell.length !== SHAPING.cellBytes) throw bad('cell must be exactly 4096 B');
      if (cell[0] !== 0x5a || cell[1] !== 0x43 || cell[2] !== CODEC.version) throw bad('bad magic/version');
      const probe = Uint8Array.from(cell); probe[14] = 0; probe[15] = 0;
      if (crc16(probe) !== ((cell[14] << 8) | cell[15])) throw bad('CRC mismatch');
      const v = new DataView(cell.buffer, cell.byteOffset, cell.byteLength);
      const cover = cell[3] & 1, seq = v.getUint32(4),
        streamBytes = v.getUint16(8), payloadLen = v.getUint16(12);
      if (cell[3] & ~1) throw bad('unknown flags');
      if (cover) {
        if (streamBytes !== 0 || payloadLen !== 0) throw bad('malformed cover cell');
        coverCells++;
        return [];
      }
      if (streamBytes === 0 || streamBytes > CODEC.capacityBytes || payloadLen !== streamBytes) {
        throw bad('bad stream length');
      }
      if (expectedSeq !== null && seq !== expectedSeq) throw bad(`cell seq ${seq}, expected ${expectedSeq}`);
      if (stream.length + streamBytes > maxBufferedBytes) throw bad('buffered bytes cap exceeded');
      // Parse against a candidate buffer; commit only if well-formed.
      const candidate = new Uint8Array(stream.length + streamBytes);
      candidate.set(stream);
      candidate.set(cell.subarray(SHAPING.headerBytes, SHAPING.headerBytes + streamBytes), stream.length);
      const frames = [];
      let off = 0;
      while (candidate.length - off >= 4) {
        const len = new DataView(candidate.buffer, candidate.byteOffset).getUint32(off);
        if (len === 0 || len > maxFrameBytes) throw bad('bad frame length in stream');
        if (candidate.length - off < 4 + len) break; // incomplete frame: wait for more cells
        frames.push(candidate.slice(off + 4, off + 4 + len));
        off += 4 + len;
      }
      stream = candidate.slice(off);
      expectedSeq = (seq + 1) >>> 0;
      return frames;
    },
    stats() { return { bufferedBytes: stream.length, coverCells, expectedSeq }; },
  });
}

// Deterministic codec measurement against the pre-registered gate.
export function runCellCodecExperiment({ seed = 4242 } = {}) {
  const r = rng(seed);
  const payloadOf = n => Uint8Array.from({ length: n }, () => Math.floor(r() * 256));
  const sizes = [1, 100, CODEC.capacityBytes - 5, CODEC.capacityBytes - 4,
    CODEC.capacityBytes, 64 * 1024, 256 * 1024, 1024 * 1024];
  const off = createCellCodec({ enabled: false });
  const probe = [payloadOf(10)];
  const passthroughExact = off.encode(probe) === probe && off.decode(probe[0])[0] === probe[0];
  let roundTrip = 0, wireExact = true, bulkOverhead = 0;
  const overheadBySize = {};
  for (const [i, n] of sizes.entries()) {
    // Split each size into 3 frames so packing across cells is exercised.
    const frames = [payloadOf(Math.ceil(n / 3)), payloadOf(Math.ceil(n / 3)),
      payloadOf(n - 2 * Math.ceil(n / 3))].filter(f => f.length > 0);
    const payloadBytes = frames.reduce((s, f) => s + f.length, 0);
    const enc = createCellCodec({ enabled: true, seed: seed + i });
    const dec = createCellCodec({ enabled: true, seed: seed + i });
    const cells = [...enc.encode(frames), ...enc.flush()];
    wireExact &&= cells.every(c => c.length === SHAPING.cellBytes) &&
      enc.encodeCover().length === SHAPING.cellBytes;
    overheadBySize[n] = cells.length * SHAPING.cellBytes / payloadBytes - 1;
    if (payloadBytes >= CODEC.bulkMinBytes) {
      bulkOverhead = Math.max(bulkOverhead, overheadBySize[n]);
    }
    const out = [];
    cells.forEach((c, j) => { out.push(...dec.decode(enc.encodeCover()), ...dec.decode(c)); });
    if (out.length === frames.length &&
        out.every((f, j) => f.length === frames[j].length && f.every((b, k) => b === frames[j][k]))) {
      roundTrip++;
    }
  }
  const enc = createCellCodec({ enabled: true, seed });
  const base = [...enc.encode([payloadOf(5000)]), ...enc.flush()];
  let flips = 0, rejected = 0;
  for (const cell of base) {
    for (const offByte of [0, 3, 5, 13, 14, 100, 4080, 4095]) {
      const mutated = Uint8Array.from(cell);
      mutated[offByte] ^= 1;
      flips++;
      try { createCellCodec({ enabled: true }).decode(mutated); } catch { rejected++; }
    }
  }
  const gate = {
    disabledPassthroughExact: passthroughExact,
    roundTripExact: roundTrip === sizes.length,
    wireCellExact: wireExact,
    bulkOverheadAtMost1: bulkOverhead <= CODEC.bulkMaxOverhead,
    corruptionRejected: rejected === flips,
  };
  gate.pass = Object.values(gate).every(Boolean);
  return { sizes, roundTrip, bulkOverhead, overheadBySize, flips, rejected, gate };
}

// Opt-in fail-closed epoch+codec pipeline (composition layer). The
// epoch adapter emits synthetic cells and the codec frames real bytes,
// but nothing composed them: a transport would still have to invent
// the glue (per-direction codec state, cover fill, spill accounting).
// This is that glue only -- unwired, no default change, no crypto
// claim (codec header/flags are plaintext; confidentiality and
// authenticity still belong to transport encryption). Scheduling,
// capacity, spill and latency come from createEpochShaper unchanged,
// accounting payload+4 stream bytes per frame so a burst's data cells
// never exceed its slots (ceil(stream/4080) <= burstSlots); remaining
// slots are cover cells, so wire per burst is fixed whether the queue
// is empty or full. Gate pre-registered before measuring: disabled =
// exact passthrough; enabled round-trip byte-exact for every frame of
// the long chat/control traces through a separate receiver; wire
// identical to the epoch adapter (reduction >=85% vs always-on, by
// construction the same schedule, so classifier recall is unchanged
// and not re-measured); p95 latency <= cycle+burst; every cell
// exactly 4096 B; invalid frame/clock/dir, bulk/unknown class, or
// over-cap queue throws atomically with no unshaped fallback.
export function createEpochCellPipeline({ enabled = false, kind, seed = 1,
  cycleMs = EPOCH.cycleMs, burstSlots = EPOCH.burstSlots,
  maxQueuedBytes = EPOCH.maxQueuedBytes } = {}) {
  const shaper = createEpochShaper({ enabled, kind, seed, cycleMs, burstSlots, maxQueuedBytes });
  const enc = [0, 1].map(dir => createCellCodec({ enabled, seed: seed ^ (0x9e37 + dir) }));
  const dec = [0, 1].map(dir => createCellCodec({ enabled, seed: seed ^ (0x9e37 + dir) }));
  let queue = []; // payloads in enqueue order, mirroring shaper queue
  let lastTMs = -Infinity;
  return Object.freeze({
    enabled: Boolean(enabled),
    kind,
    phaseMs: shaper.phaseMs,
    send(frame) {
      if (!enabled) return [frame]; // exact passthrough, no cells
      const valid = frame && (frame.dir === 0 || frame.dir === 1) &&
        frame.payload instanceof Uint8Array && frame.payload.length > 0 &&
        Number.isFinite(frame.tMs);
      if (!valid) throw new Error('epoch pipeline: invalid frame, refusing unshaped fallback');
      if (frame.tMs < lastTMs) throw new Error('epoch pipeline: non-monotonic clock, refusing unshaped fallback');
      // Shaper throws atomically on over-capacity/queue caps; only
      // queue the payload after it accepts the frame.
      shaper.enqueue({ tMs: frame.tMs, dir: frame.dir, bytes: frame.payload.length + 4 });
      lastTMs = frame.tMs;
      queue.push(frame);
      return []; // wire cells only inside bursts on advance()
    },
    advance(nowMs) {
      if (!enabled) return { cells: [], delivered: [], wireBytes: 0 };
      const { cells: slots, delivered, wireBytes } = shaper.advance(nowMs);
      const byDir = [[], []];
      for (const d of delivered) {
        const frame = queue.shift();
        if (!frame || frame.dir !== d.frame.dir || frame.payload.length + 4 !== d.frame.bytes) {
          throw new Error('epoch pipeline: internal queue divergence, refusing partial delivery');
        }
        byDir[frame.dir].push(frame.payload);
      }
      const data = byDir.map((payloads, dir) => payloads.length
        ? [...enc[dir].encode(payloads), ...enc[dir].flush()] : []);
      // Assign data cells to the earliest slots of their direction in
      // emission (jitter-sorted) order so per-direction seq order is
      // preserved; every other slot is a cover cell.
      const cells = slots.map(slot => ({ tMs: slot.tMs, dir: slot.dir,
        cell: data[slot.dir].length ? data[slot.dir].shift() : enc[slot.dir].encodeCover() }));
      if (data[0].length || data[1].length) {
        throw new Error('epoch pipeline: data cells exceed burst slots, refusing partial delivery');
      }
      return { cells, delivered: delivered.map(d => ({
        frame: { tMs: d.frame.tMs, dir: d.frame.dir, bytes: d.frame.bytes - 4 },
        latencyMs: d.latencyMs })), wireBytes };
    },
    receive({ dir, cell } = {}) {
      if (!enabled) return [cell]; // exact passthrough
      if (dir !== 0 && dir !== 1) throw new Error('epoch pipeline: invalid dir, refusing partial delivery');
      return dec[dir].decode(cell);
    },
    queued() { return { frames: queue.length,
      bytes: queue.reduce((s, f) => s + f.payload.length, 0) }; },
  });
}

// Deterministic pipeline measurement against the pre-registered gate:
// real payload bytes (deterministic filler, sizes from the long
// traces) through sender -> wire cells -> separate receiver.
export function runEpochCellPipelineExperiment({ perClass = 3, seedBase = 7000 } = {}) {
  const out = {};
  for (const [ci, kind] of ['chat', 'control'].entries()) {
    let wire = 0, passthrough = 0, frames = 0, roundTrip = 0, cover = 0, cellsTotal = 0;
    const lat = [];
    for (let i = 0; i < perClass; i++) {
      const seed = seedBase + 50000 + ci * 100000 + i;
      const raw = generateLongTrace(kind, seed);
      const r = rng(seed ^ 0x919e0);
      const payloads = raw.map(f => Uint8Array.from({ length: f.bytes },
        () => Math.floor(r() * 256)));
      const off = createEpochCellPipeline({ enabled: false, kind, seed });
      raw.forEach((f, j) => {
        const frame = { tMs: f.tMs, dir: f.dir, payload: payloads[j] };
        if (off.send(frame)[0] === frame) passthrough++;
        frames++;
      });
      const tx = createEpochCellPipeline({ enabled: true, kind, seed });
      const rx = createEpochCellPipeline({ enabled: true, kind, seed });
      raw.forEach((f, j) => tx.send({ tMs: f.tMs, dir: f.dir, payload: payloads[j] }));
      const adv = tx.advance(EPOCH.durationMs + EPOCH.cycleMs);
      wire += adv.wireBytes; cellsTotal += adv.cells.length;
      lat.push(...adv.delivered.map(d => d.latencyMs));
      const got = [[], []];
      for (const c of adv.cells) {
        if (c.cell[3] & 1) cover++;
        got[c.dir].push(...rx.receive(c));
      }
      for (const dir of [0, 1]) {
        const want = payloads.filter((_, j) => raw[j].dir === dir);
        if (got[dir].length === want.length && got[dir].every((g, j) =>
          g.length === want[j].length && g.every((b, k) => b === want[j][k]))) {
          roundTrip += want.length;
        }
      }
    }
    out[kind] = { wireBytesAvg: wire / perClass,
      passthroughRate: passthrough / frames,
      roundTripRate: roundTrip / frames,
      coverRatio: cover / cellsTotal,
      latencyP50Ms: percentile(lat, 0.5), latencyP95Ms: percentile(lat, 0.95),
      latencyMaxMs: Math.max(...lat) };
  }
  const alwaysOnWire = (EPOCH.durationMs / SHAPING.cadenceMs) * 2 * SHAPING.cellBytes;
  out.wireReduction = 1 - ((out.chat.wireBytesAvg + out.control.wireBytesAvg) / 2) / alwaysOnWire;
  out.gate = {
    disabledPassthroughExact: out.chat.passthroughRate === 1 && out.control.passthroughRate === 1,
    roundTripExact: out.chat.roundTripRate === 1 && out.control.roundTripRate === 1,
    wireReductionAtLeast85: out.wireReduction >= EPOCH.minWireReduction,
    p95LatencyAtMostCyclePlusBurst:
      out.chat.latencyP95Ms <= EPOCH.maxP95LatencyMs &&
      out.control.latencyP95Ms <= EPOCH.maxP95LatencyMs,
  };
  out.gate.pass = Object.values(out.gate).every(Boolean);
  return out;
}

// Opt-in fail-closed reorder/dedupe receiver for the cell codec. The
// codec decoder requires in-order seq and throws on duplicate/gap,
// but a datagram transport reorders and duplicates: without this
// layer one swapped pair kills the stream. This wrapper only
// re-sequences cells before the unchanged codec decoder -- unwired,
// no default change, no crypto claim. Gate pre-registered before
// measuring: disabled = exact passthrough; enabled cells shuffled
// within the window plus exact duplicates round-trip byte-exact and
// in order; duplicates (buffered or already delivered) are dropped
// and counted, never redelivered; a duplicate seq with different
// bytes, a cell beyond the window, or any malformed/CRC-bad cell
// throws with buffer and decoder state unchanged (no partial
// delivery). Cover cells pass through immediately (no seq obligation).
export const REORDER = Object.freeze({ maxBufferedCells: 64, startSeq: 0 });
export function createReorderReceiver({ enabled = false, seed = 1,
  maxBufferedCells = REORDER.maxBufferedCells,
  startSeq = REORDER.startSeq } = {}) {
  if (enabled && (!Number.isInteger(maxBufferedCells) || maxBufferedCells < 1 ||
      !Number.isInteger(startSeq) || startSeq < 0 || startSeq > 0xffffffff)) {
    throw new Error('reorder receiver: invalid window/startSeq, refusing unshaped fallback');
  }
  const dec = createCellCodec({ enabled, seed });
  const buffered = new Map(); // seq -> cell, only seq > expected
  let expected = startSeq >>> 0;
  let duplicatesDropped = 0, deliveredCells = 0, maxBuffered = 0;
  return Object.freeze({
    enabled: Boolean(enabled),
    receive(cell) {
      if (!enabled) return [cell]; // exact passthrough
      const bad = why => new Error(`reorder receiver: ${why}, refusing partial delivery`);
      if (!(cell instanceof Uint8Array) || cell.length !== SHAPING.cellBytes) throw bad('cell must be exactly 4096 B');
      if (cell[0] !== 0x5a || cell[1] !== 0x43 || cell[2] !== CODEC.version) throw bad('bad magic/version');
      const probe = Uint8Array.from(cell); probe[14] = 0; probe[15] = 0;
      if (crc16(probe) !== ((cell[14] << 8) | cell[15])) throw bad('CRC mismatch');
      if (cell[3] & ~1) throw bad('unknown flags');
      if (cell[3] & 1) return dec.decode(cell); // cover: [] , no seq
      const seq = new DataView(cell.buffer, cell.byteOffset, cell.byteLength).getUint32(4);
      const ahead = (seq - expected) >>> 0;
      if (ahead === 0) {
        // Drain this cell plus any contiguous buffered successors.
        // Codec validates stream lengths; it throws before mutating
        // its own state, and buffered successors stay buffered.
        const frames = [...dec.decode(cell)];
        deliveredCells++; expected = (expected + 1) >>> 0;
        while (buffered.has(expected)) {
          frames.push(...dec.decode(buffered.get(expected)));
          buffered.delete(expected);
          deliveredCells++; expected = (expected + 1) >>> 0;
        }
        return frames;
      }
      if (ahead > 0x7fffffff) { // behind expected: already delivered
        duplicatesDropped++;
        return [];
      }
      if (buffered.has(seq)) {
        const prev = buffered.get(seq);
        if (prev.length === cell.length && prev.every((b, i) => b === cell[i])) {
          duplicatesDropped++;
          return [];
        }
        throw bad(`conflicting duplicate seq ${seq}`);
      }
      if (ahead > maxBufferedCells || buffered.size >= maxBufferedCells) {
        throw bad(`cell seq ${seq} beyond reorder window (expected ${expected}, window ${maxBufferedCells})`);
      }
      buffered.set(seq, Uint8Array.from(cell));
      maxBuffered = Math.max(maxBuffered, buffered.size);
      return [];
    },
    // Gap report for retransmission: seqs in [expected, highest
    // buffered] not yet received. Empty when nothing is buffered:
    // tail loss is invisible here, see nackThrough().
    nack() {
      if (!enabled || buffered.size === 0) return { fromSeq: expected, missing: [] };
      let highest = 0;
      for (const seq of buffered.keys()) {
        highest = Math.max(highest, (seq - expected) >>> 0);
      }
      const missing = [];
      for (let ahead = 0; ahead <= highest; ahead++) {
        const seq = (expected + ahead) >>> 0;
        if (!buffered.has(seq)) missing.push(seq);
      }
      return { fromSeq: expected, missing };
    },
    // Epoch-end gap report: the sender announces the last data seq
    // of an epoch (e.g. at flush), making tail loss detectable —
    // seqs in [expected, endSeq] not received, including a lost
    // final cell with nothing buffered past it. Missing is capped
    // at the sender nack cap (64) per round with complete=false, so
    // a long tail recovers over repeated rounds and scan cost stays
    // bounded (buffered <= window) even for a forged far-future
    // endSeq; the sender then fails that nack closed if the seqs
    // were never retained. An endSeq already delivered past is an
    // idempotent duplicate announcement: missing [], complete true.
    // Malformed endSeq throws, state unchanged.
    nackThrough(endSeq) {
      if (!enabled) return { fromSeq: expected, throughSeq: endSeq, missing: [], complete: true };
      if (!Number.isInteger(endSeq) || endSeq < 0 || endSeq > 0xffffffff) {
        throw new Error('reorder receiver: malformed epoch end seq, refusing partial delivery');
      }
      const span = (endSeq - expected) >>> 0;
      if (span > 0x7fffffff) { // already delivered past this epoch end
        return { fromSeq: expected, throughSeq: endSeq, missing: [], complete: true };
      }
      const missing = [];
      let ahead = 0;
      for (; ahead <= span && missing.length < REORDER.maxBufferedCells; ahead++) {
        const seq = (expected + ahead) >>> 0;
        if (!buffered.has(seq)) missing.push(seq);
      }
      // Cap reached exactly at the last missing seq while the rest
      // is already buffered: the list is still complete. The extra
      // scan is bounded: it runs only when the remaining span fits
      // in the (window-bounded) buffer, else a missing seq is certain.
      let complete = ahead > span;
      if (!complete && span - ahead + 1 <= buffered.size) {
        complete = true;
        for (let rest = ahead; rest <= span; rest++) {
          if (!buffered.has((expected + rest) >>> 0)) { complete = false; break; }
        }
      }
      return { fromSeq: expected, throughSeq: endSeq, missing, complete };
    },
    stats() { return { expectedSeq: expected, bufferedCells: buffered.size,
      maxBuffered, duplicatesDropped, deliveredCells }; },
  });
}

// Deterministic reorder measurement against the pre-registered gate:
// 256 KiB payload, cells reversed in blocks of 16 (max displacement
// 15 < window 64), every 7th cell duplicated exactly.
export function runReorderExperiment({ seed = 4242 } = {}) {
  const r = rng(seed ^ 0x5eed);
  const frames = [0, 1, 2, 3].map(() =>
    Uint8Array.from({ length: 64 * 1024 }, () => Math.floor(r() * 256)));
  const off = createReorderReceiver({ enabled: false });
  const passthroughExact = off.receive(frames[0])[0] === frames[0];
  const enc = createCellCodec({ enabled: true, seed });
  const cells = [...enc.encode(frames), ...enc.flush()];
  const wire = [];
  for (let i = 0; i < cells.length; i += 16) wire.push(...cells.slice(i, i + 16).reverse());
  let duplicatesSent = 0;
  const withDups = [];
  wire.forEach((c, i) => { withDups.push(c); if (i % 7 === 0) { withDups.push(c); duplicatesSent++; } });
  const rx = createReorderReceiver({ enabled: true, seed });
  const out = [];
  for (const c of withDups) out.push(...rx.receive(c));
  const roundTripExact = out.length === frames.length && out.every((f, j) =>
    f.length === frames[j].length && f.every((b, k) => b === frames[j][k]));
  const st = rx.stats();
  // Beyond-window and conflicting-duplicate rejects, state unchanged.
  const rx2 = createReorderReceiver({ enabled: true, seed, maxBufferedCells: 4 });
  let rejects = 0;
  try { rx2.receive(cells[10]); } catch { rejects++; }
  rx2.receive(cells[2]);
  const conflict = Uint8Array.from(cells[2]); conflict[100] ^= 1;
  // Re-seal CRC so only the conflict (not corruption) triggers.
  conflict[14] = 0; conflict[15] = 0;
  const crc = crc16(conflict); conflict[14] = crc >> 8; conflict[15] = crc & 0xff;
  try { rx2.receive(conflict); } catch { rejects++; }
  const gate = {
    disabledPassthroughExact: passthroughExact,
    shuffledRoundTripExact: roundTripExact,
    duplicatesDroppedExact: st.duplicatesDropped === duplicatesSent,
    allCellsDeliveredOnce: st.deliveredCells === cells.length && st.bufferedCells === 0,
    windowBounded: st.maxBuffered <= REORDER.maxBufferedCells,
    rejectsFailClosed: rejects === 2 && rx2.stats().bufferedCells === 1,
  };
  gate.pass = Object.values(gate).every(Boolean);
  return { cells: cells.length, duplicatesSent, ...st, rejects, gate };
}

// Opt-in fail-closed retransmission sender, the missing half of the
// reorder receiver: loss previously meant a permanent stall (the
// canary fault gate only emulated retransmission; no ARQ existed).
// The sender retains the last maxRetainedCells data cells it emitted
// and answers a receiver nack() with exact 4096 B copies, so a
// retransmit is indistinguishable in size from any other cell.
// Unwired, no default change, no crypto claim. Gate pre-registered
// before measuring: disabled record() = exact passthrough; dropped
// cells recovered via one nack round-trip byte-exact and in order;
// a repeated nack is idempotent (receiver drops the duplicates);
// nack for an evicted/unknown seq, a malformed nack, or recording a
// conflicting duplicate seq throws atomically with state unchanged
// (no partial retransmit, no unshaped fallback). Retention is FIFO
// bounded: memory is capped regardless of stream length.
export const RETRANSMIT = Object.freeze({ maxRetainedCells: 128, maxNackCells: 64 });
export function createRetransmitSender({ enabled = false,
  maxRetainedCells = RETRANSMIT.maxRetainedCells } = {}) {
  if (enabled && (!Number.isInteger(maxRetainedCells) || maxRetainedCells < 1)) {
    throw new Error('retransmit sender: invalid retention cap, refusing unshaped fallback');
  }
  const retained = new Map(); // seq -> cell copy, insertion order = FIFO
  let evicted = 0, retransmitted = 0, nacksHandled = 0;
  const bad = why => new Error(`retransmit sender: ${why}, refusing partial retransmit`);
  return Object.freeze({
    enabled: Boolean(enabled),
    record(cell) {
      if (!enabled) return cell; // exact passthrough, nothing retained
      if (!(cell instanceof Uint8Array) || cell.length !== SHAPING.cellBytes) throw bad('cell must be exactly 4096 B');
      if (cell[0] !== 0x5a || cell[1] !== 0x43 || cell[2] !== CODEC.version) throw bad('bad magic/version');
      const probe = Uint8Array.from(cell); probe[14] = 0; probe[15] = 0;
      if (crc16(probe) !== ((cell[14] << 8) | cell[15])) throw bad('CRC mismatch');
      if (cell[3] !== 0) throw bad('only data cells are retained');
      const seq = new DataView(cell.buffer, cell.byteOffset, cell.byteLength).getUint32(4);
      const prev = retained.get(seq);
      if (prev) {
        if (prev.every((b, i) => b === cell[i])) return cell; // exact re-record: no-op
        throw bad(`conflicting duplicate seq ${seq}`);
      }
      retained.set(seq, Uint8Array.from(cell));
      while (retained.size > maxRetainedCells) {
        retained.delete(retained.keys().next().value);
        evicted++;
      }
      return cell;
    },
    handleNack(nack) {
      if (!enabled) throw bad('disabled sender holds no retention');
      const missing = nack && nack.missing;
      if (!Array.isArray(missing) || missing.length > RETRANSMIT.maxNackCells ||
          missing.some(s => !Number.isInteger(s) || s < 0 || s > 0xffffffff) ||
          new Set(missing).size !== missing.length) {
        throw bad('malformed nack');
      }
      if (missing.length === 0) return [];
      // Atomic: every requested seq must be retained before any cell
      // is returned; an evicted seq fails the whole nack closed.
      for (const seq of missing) {
        if (!retained.has(seq)) throw bad(`seq ${seq} not retained (evicted or never sent)`);
      }
      nacksHandled++;
      retransmitted += missing.length;
      return missing.map(seq => Uint8Array.from(retained.get(seq)));
    },
    stats() { return { retainedCells: retained.size, evicted,
      retransmitted, nacksHandled }; },
  });
}

// Deterministic retransmission measurement against the gate above:
// 2x64 KiB frames, every 9th cell dropped on the wire (tail kept, so
// the gap is nack-detectable), one nack round recovers byte-exact.
export function runRetransmitExperiment({ seed = 4242 } = {}) {
  const r = rng(seed ^ 0x9ac4);
  const frames = [0, 1].map(() =>
    Uint8Array.from({ length: 64 * 1024 }, () => Math.floor(r() * 256)));
  const off = createRetransmitSender({ enabled: false });
  const passthroughExact = off.record(frames[0]) === frames[0];
  const enc = createCellCodec({ enabled: true, seed });
  const cells = [...enc.encode(frames), ...enc.flush()];
  const tx = createRetransmitSender({ enabled: true });
  cells.forEach(c => tx.record(c));
  const dropped = cells.filter((_, i) => i % 9 === 4 && i < cells.length - 1);
  const droppedSeqs = dropped.map(c =>
    new DataView(c.buffer, c.byteOffset, c.byteLength).getUint32(4));
  const rx = createReorderReceiver({ enabled: true, seed });
  const out = [];
  cells.forEach((c, i) => { if (!(i % 9 === 4 && i < cells.length - 1)) out.push(...rx.receive(c)); });
  const nack = rx.nack();
  const resent = tx.handleNack(nack);
  for (const c of resent) out.push(...rx.receive(c));
  const roundTripExact = out.length === frames.length && out.every((f, j) =>
    f.length === frames[j].length && f.every((b, k) => b === frames[j][k]));
  // Repeated nack: same cells again, receiver drops every duplicate.
  const resentAgain = tx.handleNack(nack);
  const dupsBefore = rx.stats().duplicatesDropped;
  for (const c of resentAgain) rx.receive(c);
  const duplicatesDropped = rx.stats().duplicatesDropped - dupsBefore;
  // Fail-closed: evicted seq, malformed nack, conflicting re-record.
  const small = createRetransmitSender({ enabled: true, maxRetainedCells: 4 });
  cells.slice(0, 8).forEach(c => small.record(c));
  let rejects = 0;
  try { small.handleNack({ missing: [0] }); } catch { rejects++; }
  try { tx.handleNack({ missing: [1, 1] }); } catch { rejects++; }
  try { tx.handleNack({ missing: 'x' }); } catch { rejects++; }
  const conflict = Uint8Array.from(cells[1]); conflict[100] ^= 1;
  conflict[14] = 0; conflict[15] = 0;
  const crc = crc16(conflict); conflict[14] = crc >> 8; conflict[15] = crc & 0xff;
  try { tx.record(conflict); } catch { rejects++; }
  const gate = {
    disabledPassthroughExact: passthroughExact,
    nackExact: JSON.stringify(nack.missing) === JSON.stringify(droppedSeqs),
    recoveredRoundTripExact: roundTripExact,
    resentCellsFixedSize: resent.every(c => c.length === SHAPING.cellBytes),
    repeatedNackIdempotent: resentAgain.length === resent.length &&
      duplicatesDropped === resent.length,
    retentionBounded: small.stats().retainedCells === 4 && small.stats().evicted === 4,
    rejectsFailClosed: rejects === 4,
  };
  gate.pass = Object.values(gate).every(Boolean);
  return { cells: cells.length, dropped: dropped.length,
    retransmitted: tx.stats().retransmitted, rejects, gate };
}

// Deterministic tail-loss fuzz over the nackThrough recovery path.
// Gate pre-registered before measuring: every trial (fixed seed)
// drops a random tail (>=1 final cell) plus interior cells, reorders
// within blocks, duplicates cells, and drops retransmits too; the
// receiver must emit only an exact prefix of the original frames at
// every step (no partial/duplicate emission), each nackThrough
// missing list must be exactly the first <=64 undelivered seqs with
// `complete` true iff that list covers every undelivered seq through
// endSeq, recovery must finish byte-exact within the round cap, and
// forged/evicted/malformed nacks must fail closed with state
// unchanged. Opt-in harness only; no wire/default change.
export function runTailLossFuzzExperiment({ seed = 20261217, trials = 40 } = {}) {
  const r = rng(seed ^ 0x7a11);
  const seqOf = c => new DataView(c.buffer, c.byteOffset, c.byteLength).getUint32(4);
  const exactPrefix = (out, frames) => out.length <= frames.length &&
    out.every((f, j) => f.length === frames[j].length &&
      f.every((b, k) => b === frames[j][k]));
  let tailDropped = 0, interiorDropped = 0, duplicatesSent = 0,
    retransmitDropped = 0, roundsTotal = 0, roundsMax = 0,
    prefixViolations = 0, nackViolations = 0, recovered = 0;
  const shuffleBlocks = (arr, block) => {
    const out = [];
    for (let i = 0; i < arr.length; i += block) {
      const part = arr.slice(i, i + block);
      for (let j = part.length - 1; j > 0; j--) {
        const k = Math.floor(r() * (j + 1));
        [part[j], part[k]] = [part[k], part[j]];
      }
      out.push(...part);
    }
    return out;
  };
  for (let trial = 0; trial < trials; trial++) {
    const frameCount = 1 + Math.floor(r() * 3);
    const frames = Array.from({ length: frameCount }, () =>
      Uint8Array.from({ length: 1 + Math.floor(r() * 150000) },
        () => Math.floor(r() * 256)));
    const enc = createCellCodec({ enabled: true, seed: seed + trial });
    const cells = [...enc.encode(frames), ...enc.flush()];
    const endSeq = seqOf(cells[cells.length - 1]);
    const tx = createRetransmitSender({ enabled: true, maxRetainedCells: 512 });
    cells.forEach(c => tx.record(c));
    const tail = 1 + Math.floor(r() * Math.min(90, cells.length - 1));
    tailDropped += tail;
    const undelivered = new Set(cells.map(seqOf));
    const wire = [];
    cells.forEach((c, i) => {
      if (i >= cells.length - tail) return; // tail loss
      if (r() < 0.15) { interiorDropped++; return; }
      wire.push(c);
    });
    const rx = createReorderReceiver({ enabled: true, seed: seed + trial,
      maxBufferedCells: 256 }); // window > nack cap: cap still binds
    const out = [];
    const deliver = c => {
      out.push(...rx.receive(c));
      undelivered.delete(seqOf(c));
      if (!exactPrefix(out, frames)) prefixViolations++;
    };
    for (const c of shuffleBlocks(wire, 8 + Math.floor(r() * 9))) {
      deliver(c);
      if (r() < 0.1) { duplicatesSent++; deliver(c); }
    }
    let rounds = 0;
    while (undelivered.size > 0 && rounds < 12) {
      rounds++;
      const nack = rx.nackThrough(endSeq);
      const want = [...undelivered].sort((a, b) => a - b)
        .filter(s => s >= nack.fromSeq);
      if (JSON.stringify(nack.missing) !==
            JSON.stringify(want.slice(0, RETRANSMIT.maxNackCells)) ||
          nack.complete !== (want.length <= RETRANSMIT.maxNackCells)) {
        nackViolations++;
      }
      const resent = tx.handleNack(nack);
      for (const c of shuffleBlocks(resent, 8)) {
        if (rounds <= 6 && r() < 0.2) { retransmitDropped++; continue; }
        deliver(c);
        if (r() < 0.1) { duplicatesSent++; deliver(c); }
      }
    }
    roundsTotal += rounds;
    roundsMax = Math.max(roundsMax, rounds);
    const st = rx.stats();
    if (undelivered.size === 0 && exactPrefix(out, frames) &&
        out.length === frames.length && st.bufferedCells === 0 &&
        st.deliveredCells === cells.length) recovered++;
    if (trial === 0) { // fail-closed probes on a recovered receiver
      var forgedMissing = rx.nackThrough((endSeq + 100000) >>> 0).missing.length;
      var rejects = 0;
      const before = rx.stats();
      try { tx.handleNack(rx.nackThrough((endSeq + 100000) >>> 0)); } catch { rejects++; }
      const small = createRetransmitSender({ enabled: true, maxRetainedCells: 4 });
      cells.slice(0, 8).forEach(c => small.record(c));
      try { small.handleNack({ missing: [0, 7] }); } catch { rejects++; }
      try { rx.nackThrough(-1); } catch { rejects++; }
      var stateUnchanged = JSON.stringify(rx.stats()) === JSON.stringify(before);
    }
  }
  const gate = {
    allTrialsRecoveredByteExact: recovered === trials,
    noPartialOrDuplicateEmission: prefixViolations === 0,
    nackListsAndCompletenessExact: nackViolations === 0,
    forgedEndSeqCapped: forgedMissing === RETRANSMIT.maxNackCells,
    rejectsFailClosed: rejects === 3 && stateUnchanged,
    tailLossExercised: tailDropped >= trials,
  };
  gate.pass = Object.values(gate).every(Boolean);
  return { trials, recovered, tailDropped, interiorDropped,
    duplicatesSent, retransmitDropped, roundsTotal, roundsMax,
    prefixViolations, nackViolations, rejects, gate };
}
