// Local WAN run (docs/local-wan.md): real multi-node probes over
// loopback TCP with honestly-labelled simulated impairment, at zero
// cost, judged only by evidence_manifest/v1 (src/evidence-manifest.js).
//
// Honesty boundary: every socket binds/dials 127.0.0.1 on an ephemeral
// port; delay/jitter/drop are applied in-process before sending and
// are reported as simulated. This proves node-to-node delivery,
// error/latency/recovery behaviour under that simulation and nothing
// about a real LAN/WAN path, NAT traversal, public reachability or
// the external 72h canary -- the manifest validator forces those
// restrictions, so the best possible verdict is
// 'pass-with-restrictions', never a plain 'pass'. Nothing here
// contracts, spends, deploys, or binds a non-loopback address.
import { createServer, connect } from 'node:net';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { validateEvidenceManifest, LOCAL_WAN_LIMITS }
  from './evidence-manifest.js';

export const LOCAL_WAN_DEFAULTS = Object.freeze({
  nodes: 5, probesPerLink: 10,
  impairment: Object.freeze({ baseDelayMs: 30, jitterMs: 20,
    dropEvery: 7, seed: 20261218, maxAttempts: 3 }),
  thresholds: Object.freeze({ maxErrorRate: LOCAL_WAN_LIMITS.maxErrorRate,
    minDeliveryShare: LOCAL_WAN_LIMITS.minDeliveryShare,
    maxLatencyP50Ms: LOCAL_WAN_LIMITS.maxLatencyP50Ms,
    maxLatencyP95Ms: LOCAL_WAN_LIMITS.maxLatencyP95Ms,
    maxLatencyP99Ms: LOCAL_WAN_LIMITS.maxLatencyP99Ms,
    maxRecoveryMs: LOCAL_WAN_LIMITS.maxRecoveryMs }),
});
const BIND_HOST = '127.0.0.1';
const MAX_FRAME_BYTES = 8192;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
// Deterministic PRNG (mulberry32) so the impairment pattern replays.
function rng(seed) {
  let a = seed >>> 0;
  return () => { a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}
export function percentile(values, q) {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1,
    Math.ceil(q * sorted.length) - 1)];
}
const round3 = (v) => Math.round(v * 1000) / 1000;
function stableStringify(v) {
  if (Array.isArray(v)) return `[${v.map(stableStringify).join(',')}]`;
  if (v && typeof v === 'object')
    return `{${Object.keys(v).sort()
      .map((k) => `${JSON.stringify(k)}:${stableStringify(v[k])}`).join(',')}}`;
  return JSON.stringify(v);
}
const artifact = (name, value) => {
  const body = stableStringify(value);
  return { name, sha256: sha256(body), bytes: Buffer.byteLength(body) };
};

function checkOptions(o) {
  const bad = (why) => new TypeError(`local-wan: ${why}`);
  if (!Number.isInteger(o.nodes) ||
      o.nodes < LOCAL_WAN_LIMITS.minNodes ||
      o.nodes > LOCAL_WAN_LIMITS.maxNodes)
    throw bad(`nodes must be an integer in [${LOCAL_WAN_LIMITS.minNodes}, ${LOCAL_WAN_LIMITS.maxNodes}]`);
  if (!Number.isInteger(o.probesPerLink) ||
      o.probesPerLink < LOCAL_WAN_LIMITS.minProbesPerLink ||
      o.probesPerLink > LOCAL_WAN_LIMITS.maxProbesPerLink)
    throw bad('probesPerLink out of pre-fixed range');
  const imp = o.impairment;
  if (!imp || !(imp.baseDelayMs >= 0 && imp.baseDelayMs <= 200) ||
      !(imp.jitterMs >= 0 && imp.jitterMs <= 200) ||
      !(imp.dropEvery === 0 ||
        (Number.isInteger(imp.dropEvery) && imp.dropEvery >= 3)) ||
      !Number.isInteger(imp.seed) ||
      !Number.isInteger(imp.maxAttempts) ||
      imp.maxAttempts < 1 || imp.maxAttempts > 5)
    throw bad('impairment out of pre-fixed range');
  if (!/^[0-9a-f]{40}$/i.test(o.commitSha ?? ''))
    throw bad('commitSha (40 hex) required: evidence must name the code it ran');
  if (typeof o.runId !== 'string' || !o.runId.trim() || /[<>]/.test(o.runId))
    throw bad('runId required (non-placeholder)');
  if (o.provenance?.dirty !== false ||
      !/^[0-9a-f]{64}$/i.test(o.provenance?.inputsSha256 ?? ''))
    throw bad('provenance {dirty:false, inputsSha256:64hex} required');
}

/**
 * Run the local multi-node probe + recovery/stranger/replay drills.
 * Returns { manifest, gate } where gate is the evidence_manifest/v1
 * verdict; this function never upgrades it. Throws only on invalid
 * options, before any socket opens.
 */
export async function runLocalWan(options = {}) {
  const o = { ...LOCAL_WAN_DEFAULTS, ...options,
    impairment: { ...LOCAL_WAN_DEFAULTS.impairment,
      ...(options.impairment ?? {}) },
    thresholds: { ...LOCAL_WAN_DEFAULTS.thresholds,
      ...(options.thresholds ?? {}) } };
  checkOptions(o);
  const key = randomBytes(32); // ephemeral, never leaves this process
  const roster = Array.from({ length: o.nodes }, (_, i) => `node-${i}`);
  const tag = (from, seq, payloadHash) => createHmac('sha256', key)
    .update(`${from}.${seq}.${payloadHash}`).digest('hex');
  const nodes = new Map(); // id -> { server, port, sockets, seen }
  const stats = { attempts: 0, simulatedDrops: 0,
    unauthenticatedAdmitted: 0, replayRejected: 0, corruptedBytes: 0 };
  const rand = rng(o.impairment.seed);

  async function startNode(id) {
    const seen = new Set(), sockets = new Set();
    const server = createServer((socket) => {
      sockets.add(socket);
      socket.on('close', () => sockets.delete(socket));
      socket.on('error', () => {});
      let buf = '';
      socket.setEncoding('utf8');
      socket.on('data', (chunk) => {
        buf += chunk;
        if (buf.length > MAX_FRAME_BYTES) { socket.destroy(); return; }
        let nl;
        while ((nl = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, nl); buf = buf.slice(nl + 1);
          let frame = null;
          try { frame = JSON.parse(line); } catch { /* rejected below */ }
          const reply = (ok, reason) => socket.write(
            `${JSON.stringify({ ok, seq: frame?.seq ?? null, reason })}\n`);
          if (frame && typeof frame.payload === 'string' &&
              frame.payloadHash !== sha256(frame.payload))
            stats.corruptedBytes += Buffer.byteLength(frame.payload);
          if (!frame || !roster.includes(frame.from) ||
              !Number.isInteger(frame.seq) ||
              typeof frame.payload !== 'string' ||
              frame.payloadHash !== sha256(frame.payload) ||
              frame.tag !== tag(frame.from, frame.seq, frame.payloadHash))
            { reply(false, 'unauthenticated'); continue; }
          const idem = `${frame.from}:${frame.seq}`;
          if (seen.has(idem)) { reply(false, 'replay'); continue; }
          seen.add(idem);
          reply(true, 'ok');
        }
      });
    });
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, BIND_HOST, resolve); // loopback only, ephemeral
    });
    const entry = { server, sockets, port: server.address().port };
    nodes.set(id, entry);
    return entry;
  }
  async function stopNode(id) {
    const entry = nodes.get(id);
    if (!entry) return;
    nodes.delete(id);
    for (const s of entry.sockets) s.destroy();
    await new Promise((r) => entry.server.close(r));
  }
  // One raw frame exchange; resolves {ok, reason} or {ok:false,error}.
  function exchange(port, frame, timeoutMs = 2000) {
    return new Promise((resolve) => {
      const socket = connect(port, BIND_HOST);
      let buf = '', done = false;
      const finish = (v) => { if (!done) { done = true;
        socket.destroy(); resolve(v); } };
      socket.setTimeout(timeoutMs, () => finish({ ok: false, error: 'timeout' }));
      socket.on('error', (e) => finish({ ok: false, error: e.code ?? 'error' }));
      socket.setEncoding('utf8');
      socket.on('connect', () => socket.write(`${JSON.stringify(frame)}\n`));
      socket.on('data', (chunk) => {
        buf += chunk;
        const nl = buf.indexOf('\n');
        if (nl < 0) return;
        try { finish(JSON.parse(buf.slice(0, nl))); }
        catch { stats.corruptedBytes += Buffer.byteLength(buf); finish({ ok: false, error: 'bad-reply' }); }
      });
    });
  }
  let seq = 0;
  const makeFrame = (from) => {
    const s = ++seq;
    const payload = `zion-local-wan:${from}:${s}`;
    const payloadHash = sha256(payload);
    return { from, seq: s, payload, payloadHash,
      tag: tag(from, s, payloadHash) };
  };
  // One logical probe: simulated delay/drop per attempt, bounded retry.
  async function probe(from, toId) {
    const started = performance.now();
    let lastFailure = 'node-unavailable', droppedAttempts = 0;
    for (let attempt = 1; attempt <= o.impairment.maxAttempts; attempt++) {
      stats.attempts++;
      const dropped = o.impairment.dropEvery > 0 &&
        stats.attempts % o.impairment.dropEvery === 0;
      const delay = o.impairment.baseDelayMs +
        rand() * o.impairment.jitterMs;
      if (delay > 0) await sleep(delay);
      if (dropped) { stats.simulatedDrops++; droppedAttempts++; lastFailure = 'simulated-drop'; continue; }
      const port = nodes.get(toId)?.port;
      if (!port) { lastFailure = 'node-unavailable'; continue; }
      const res = await exchange(port, makeFrame(from));
      if (res.ok) return { ok: true, latencyMs: performance.now() - started };
      lastFailure = res.error === 'timeout' ? 'timeout'
        : res.error ? 'connect-error' : 'rejected';
    }
    return { ok: false, latencyMs: performance.now() - started,
      failureClass: droppedAttempts === o.impairment.maxAttempts
        ? 'simulated-drop-exhausted' : lastFailure };
  }

  const latencies = [];
  let baselineOk = 0, baselineTotal = 0;
  let recoveryOk = 0, recoveryTotal = 0, recoveryMs = null;
  let recoveryProbeFailures = 0;
  const failureClasses = { 'simulated-drop-exhausted': 0, timeout: 0,
    'connect-error': 0, rejected: 0, 'node-unavailable': 0 };
  try {
    for (const id of roster) await startNode(id);
    // Baseline: every ordered pair, links in parallel, probes serial
    // per link so latency is per-probe, not queueing artefacts.
    const links = [];
    for (const from of roster) for (const to of roster)
      if (from !== to) links.push([from, to]);
    await Promise.all(links.map(async ([from, to]) => {
      for (let i = 0; i < o.probesPerLink; i++) {
        const r = await probe(from, to);
        baselineTotal++;
        if (r.ok) { baselineOk++; latencies.push(r.latencyMs); }
        else failureClasses[r.failureClass]++;
      }
    }));
    // Stranger drill: forged tag must never be admitted.
    const stranger = await exchange(nodes.get(roster[0]).port,
      { ...makeFrame(roster[0]), tag: '0'.repeat(64) });
    if (stranger.ok) stats.unauthenticatedAdmitted++;
    // Replay drill: same authenticated frame twice, second rejected.
    const frame = makeFrame(roster[0]);
    await exchange(nodes.get(roster[1]).port, frame);
    const replay = await exchange(nodes.get(roster[1]).port, frame);
    if (!replay.ok && replay.reason === 'replay') stats.replayRejected++;
    // Recovery drill: kill last node, observe a failed probe, restart
    // it, and measure time to first successful probe from a peer.
    const victim = roster[roster.length - 1];
    const oldPort = nodes.get(victim).port;
    await stopNode(victim);
    const down = await exchange(oldPort, makeFrame(roster[0]), 500);
    if (!down.ok) recoveryProbeFailures++;
    const restartStarted = performance.now();
    await startNode(victim);
    for (const from of roster.slice(0, -1)) {
      const r = await probe(from, victim);
      recoveryTotal++;
      if (!r.ok) failureClasses[r.failureClass]++;
      if (r.ok) {
        recoveryOk++; latencies.push(r.latencyMs);
        if (recoveryMs === null)
          recoveryMs = performance.now() - restartStarted;
      }
    }
    if (recoveryMs === null) recoveryMs = performance.now() - restartStarted;
  } finally {
    for (const id of [...nodes.keys()]) await stopNode(id);
  }

  const probeOk = baselineOk + recoveryOk;
  const probeTotal = baselineTotal + recoveryTotal;
  const config = { scope: 'loopback-simulated-wan',
    externalWanProven: false, bindHost: BIND_HOST, nodes: o.nodes,
    probesPerLink: o.probesPerLink, impairment: { ...o.impairment },
    thresholds: { ...o.thresholds } };
  const ledger = [
    { phase: 'baseline', probeOk: baselineOk, probeTotal: baselineTotal,
      unauthenticatedAdmitted: 0, cumulativeCostUsd: 0 },
    { phase: 'recovery', probeOk: recoveryOk, probeTotal: recoveryTotal,
      unauthenticatedAdmitted: stats.unauthenticatedAdmitted,
      cumulativeCostUsd: 0 },
  ];
  const metrics = { probeOk, probeTotal, attempts: stats.attempts,
    simulatedDrops: stats.simulatedDrops,
    retries: stats.attempts - probeTotal,
    errorRate: probeTotal ? 1 - probeOk / probeTotal : 1,
    deliveryShare: probeTotal ? probeOk / probeTotal : 0,
    latencyP50Ms: round3(percentile(latencies, 0.5) ?? 0),
    latencyP95Ms: round3(percentile(latencies, 0.95) ?? 0),
    latencyP99Ms: round3(percentile(latencies, 0.99) ?? 0),
    recoveryMs: round3(recoveryMs ?? 0), recoveryProbeFailures,
    unauthenticatedAdmitted: stats.unauthenticatedAdmitted,
    replayRejected: stats.replayRejected, actualCostUsd: 0,
    failureClasses, corruptedBytes: stats.corruptedBytes,
    recoveryPeersOk: recoveryOk, recoveryPeersTotal: recoveryTotal,
    recoveryComplete: recoveryTotal > 0 && recoveryOk === recoveryTotal };
  const manifest = { schema: 'evidence_manifest/v1', runKind: 'local-wan',
    runId: o.runId, commitSha: o.commitSha,
    createdAt: new Date().toISOString(),
    cost: { mode: 'zero', budgetCapUsd: 0, actualCostUsd: 0,
      spendApprovedByOperator: false },
    provenance: { dirty: false,
      inputsSha256: o.provenance.inputsSha256.toLowerCase(),
      seeds: { impairment: o.impairment.seed },
      environment: { node: process.version, platform: process.platform,
        arch: process.arch } },
    config, ledger, metrics,
    artifacts: [artifact('config', config), artifact('ledger', ledger),
      artifact('metrics', metrics)] };
  return { manifest, gate: validateEvidenceManifest(manifest) };
}
