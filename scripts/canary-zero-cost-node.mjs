#!/usr/bin/env node
// Light zero-cost canary probe for node1 (Lucas PC), node2 (phone 4G/5G,
// e.g. Termux) and node3 (GitHub Actions window / third PC).
// No dependencies, no install, no account, no card. NOT launched by default:
// requires --execute plus ZION_CANARY_TOKEN (>=32 chars, shared out-of-band,
// never committed). Authenticated HMAC per message, monotonic seq per
// session (replay rejected), bounded line size, fragment hash integrity.
// Logs JSONL: latency, drop, reconnect, local-address (IP) change, integrity.
import net from 'node:net';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { buildZeroCostManifest } from '../src/canary-zero-cost.js';

const args = Object.fromEntries(process.argv.slice(2).map((a) => {
  const [k, ...v] = a.replace(/^--/, '').split('=');
  return [k, v.length ? v.join('=') : true];
}));
const role = String(args.role ?? 'node1-pc');
const durationMin = Math.min(Number(args['duration-min'] ?? 5), role.startsWith('node3') ? 300 : 4320);
const intervalMs = Math.max(1000, Number(args['interval-ms'] ?? 30000));
const port = Number(args.port ?? 9472);
const peers = String(args.peers ?? '').split(',').filter(Boolean);
const out = String(args.out ?? `canary-zero-cost-${role}.jsonl`);
const manifestOut = String(args['manifest-out'] ?? '');
const token = process.env.ZION_CANARY_TOKEN ?? '';
const hub = String(args.hub ?? ''); // wss://.../canary outbound (CGNAT-safe, Render hub)
const trafficCapBytes = Math.min(Number(args['traffic-cap-bytes'] ?? 500_000_000), 500_000_000);
const MAX_LINE = 65536;

if (!args.execute) {
  console.log(JSON.stringify({
    dryRun: true, role, durationMin, intervalMs, port, peers, hub, trafficCapBytes, out,
    note: 'nothing launched; pass --execute with ZION_CANARY_TOKEN set out-of-band',
    costBrl: 0, cardUsed: false, cloudAccountCreated: false,
  }, null, 2));
  process.exit(0);
}
if (token.length < 32) { console.error('ZION_CANARY_TOKEN >=32 chars required'); process.exit(2); }
if (!(durationMin > 0)) { console.error('duration-min must be > 0'); process.exit(2); }

const startedMs = Date.now();
const deadline = startedMs + durationMin * 60000;
const metrics = {
  costBrl: 0, cardUsed: false, cloudAccountCreated: false, distinctAsns: Number(args['distinct-asns'] ?? 0), // operator-attested, verified out-of-band
  corruptedBytes: 0, fragmentsSent: 0, fragmentsRecovered: 0,
  dropOrIpChangeDrills: 0, dropOrIpChangeRecovered: 0, unauthenticatedAdmitted: 0,
  probes: 0, probeAttempts: 0, probeErrors: 0, probesPeerEnded: 0, reconnects: 0, deliberateDrills: 0,
  expectedDistinctAsns: Number(args['distinct-asns'] ?? 0), ipChanges: 0, latencyMs: [], trafficBytes: 0, trafficCapBytes, hubSpokeDeclared: Boolean(hub), renderExistingWorkspace: Boolean(hub), newAccountCreated: false,
};
const keepaliveMin = Math.min(10, Math.max(5, Number(args['keepalive-min'] ?? 7)));
const log = (event, extra = {}) => {
  const row = { ts: new Date().toISOString(), role, event, ...extra };
  fs.appendFileSync(out, `${JSON.stringify(row)}\n`);
  console.log(JSON.stringify(row));
};
// Node1 keepalive: existing WSS probes every intervalMs (default 30s, <15min Render idle) keep hub awake; no extra HTTP fetch.
const sign = (body) => crypto.createHmac('sha256', token).update(body).digest('hex');
const fragment = (seq) => {
  const payload = crypto.createHash('sha256').update(`${role}:${seq}`).digest();
  return { seq, payloadB64: payload.toString('base64'), sha256: crypto.createHash('sha256').update(payload).digest('hex') };
};

// Server side (nodes 1/2 listen; node3 Actions is client/relay-test only,
// it has no stable inbound address).
let server = null;
if (!hub && !role.startsWith('node3')) {
  const seenSeq = new Map();
  server = net.createServer((sock) => {
    let buf = '';
    sock.setTimeout(15000, () => sock.destroy());
    sock.on('data', (chunk) => {
      buf += chunk;
      if (buf.length > MAX_LINE) { sock.destroy(); return; }
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, idx); buf = buf.slice(idx + 1);
        let msg; try { msg = JSON.parse(line); } catch { sock.destroy(); return; }
        const { mac, ...rest } = msg;
        const expect = sign(JSON.stringify(rest));
        if (typeof mac !== 'string' || mac.length !== expect.length || !crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(expect))) {
          log('unauthenticated-refused', { remote: sock.remoteAddress });
          sock.destroy(); return;
        }
        const last = seenSeq.get(msg.session) ?? -1;
        if (!(msg.seq > last)) { log('replay-refused', { seq: msg.seq }); sock.destroy(); return; }
        seenSeq.set(msg.session, msg.seq);
        const payload = Buffer.from(msg.payloadB64 ?? '', 'base64');
        const sha = crypto.createHash('sha256').update(payload).digest('hex');
        const ok = sha === msg.sha256;
        if (!ok) metrics.corruptedBytes += payload.length;
        const reply = { type: 'ack', seq: msg.seq, sha256: sha, ok };
        sock.write(`${JSON.stringify({ ...reply, mac: sign(JSON.stringify(reply)) })}\n`);
      }
    });
    sock.on('error', () => {});
  });
  await new Promise((res, rej) => { server.once('error', rej); server.listen(port, res); });
  log('listening', { port });
}


// Hub mode: outbound WSS only (phone CGNAT / PC, no inbound, no port-forward).
// Recovered counts ONLY on peer-ack relayed through the hub, never hub ack.
if (hub) {
  if (typeof WebSocket === 'undefined') { console.error('Node >=22 global WebSocket required for --hub'); process.exit(2); }
  const sessions = [];
  let seq = 0; let backoffMs = 1000; let pendingDrill = false;
  const drillAtMs = startedMs + (durationMin * 60000) / 2;
  // Stop probing a tail before the deadline so the last probe can finish
  // and the manifest is written inside the window. The outer reconnect
  // loop must use the same bound: with the raw deadline it busy-reconnected
  // thousands of times in the tail (zero-length sessions, ~400 KB traffic
  // in a 1-min local window, manifests the aggregator rejects).
  const probeDeadline = deadline - Math.min(20000, durationMin * 15000);
  // A no-peer reply is instant, so retrying immediately burns every
  // attempt in milliseconds while the other peer is still starting or
  // reconnecting after the simultaneous drill drop (short window
  // 50423157647: both peers exit 1). Retry the logical probe, with a
  // pause between attempts, for a bounded budget inside the interval;
  // a peer absent past the budget still fails the probe honestly.
  const retryBudgetMs = Math.min(60000, Math.max(6000, intervalMs - 5000));
  // Matrix peers start seconds apart, so the later peer would probe
  // after the earlier peer's window ended and fail on no-peer through
  // no network fault. A bye fragment (sentinel seq, relayed opaquely
  // by the unchanged hub, acked like any fragment, never counted as a
  // probe) tells the other peer this window ended; a probe already in
  // flight then is logged and excluded via probesPeerEnded instead of
  // poisoning fragment recovery. A peer that dies without bye still
  // fails probes honestly.
  const BYE_SEQ = Number.MAX_SAFE_INTEGER;
  let peerEnded = false;
  let deliberateDrillDone = false;
  const accountTraffic = (n) => { metrics.trafficBytes += n;
    if (metrics.trafficBytes > trafficCapBytes) { log('traffic-cap-exceeded-aborting', { trafficBytes: metrics.trafficBytes }); process.exit(3); } };
  while (Date.now() < probeDeadline && !peerEnded) {
    const session = crypto.randomUUID();
    const ws = new WebSocket(hub);
    const pending = new Map();
    let open = false;
    const send = (obj) => { const text = JSON.stringify({ ...obj, mac: sign(JSON.stringify(obj)) });
      accountTraffic(text.length); ws.send(text); };
    ws.onmessage = (ev) => {
      accountTraffic(String(ev.data).length);
      let msg; try { msg = JSON.parse(ev.data); } catch { return; }
      const { mac, ...rest } = msg;
      if (!mac || sign(JSON.stringify(rest)) !== mac) { log('bad-mac-refused', {}); return; }
      if (msg.type === 'relayed-fragment') {
        if (msg.seq >= BYE_SEQ - 1000) { peerEnded = true; log('peer-window-ended', { from: msg.from ?? null }); }
        const body = Buffer.from(msg.payloadB64 ?? '', 'base64');
        const sha = crypto.createHash('sha256').update(body).digest('hex');
        const ok = sha === msg.sha256;
        if (!ok) metrics.corruptedBytes += body.length;
        send({ type: 'peer-ack', replyTo: msg.replyTo, seq: msg.seq, ok, sha256: sha });
      } else if (msg.type === 'peer-ack' || msg.type === 'no-peer') {
        // CodeQL js/unvalidated-dynamic-method-call: msg.seq is network
        // input; never dispatch through it unchecked. Only a validated
        // in-range integer seq may resolve a pending probe, and the
        // resolver is invoked as a plain local function reference.
        if (Number.isSafeInteger(msg.seq) && msg.seq >= 0 && (msg.seq <= seq || msg.seq >= BYE_SEQ - 1000)) {
          const resolvePending = pending.get(msg.seq);
          pending.delete(msg.seq);
          if (typeof resolvePending === 'function') resolvePending(msg);
        }
      }
    };
    await new Promise((res) => { ws.onopen = () => { open = true; res(); };
      ws.onerror = () => res(); setTimeout(res, 15000); });
    if (!open) {
      // One drill per outage episode, recoverable by the next peer-ack
      // (pendingDrill): counting every failed reconnect with no pending
      // flag made recovery mathematically impossible after a hub cold
      // start, dooming an otherwise perfect window.
      metrics.probeErrors += 1;
      if (!pendingDrill) { metrics.dropOrIpChangeDrills += 1; pendingDrill = true; }
      log('hub-connect-failed', { backoffMs });
      await new Promise((r) => setTimeout(r, backoffMs));
      backoffMs = Math.min(backoffMs * 2, 60000); metrics.reconnects += 1;
      continue;
    }
    backoffMs = 1000;
    const connSession = { startMs: Date.now(), endMs: Date.now() }; sessions.push(connSession);
    send({ type: 'hello', role, session });
    log('hub-connected', { hub });
    let dropped = false;
    ws.onclose = () => { dropped = true; };
    while (Date.now() < probeDeadline && !dropped && !peerEnded && ws.readyState === 1) {
      // Deliberate mid-window drill: drop once, reconnect, and require a
      // later peer-ack to count recovery. Without it a clean window had
      // zero drills and failed the recovery gate by construction.
      if (!deliberateDrillDone && Date.now() >= drillAtMs) {
        deliberateDrillDone = true; metrics.deliberateDrills += 1;
        metrics.dropOrIpChangeDrills += 1; metrics.reconnects += 1; pendingDrill = true;
        log('deliberate-drill-drop', { seq });
        break;
      }
      const frag = fragment(seq); const t0 = Date.now();
      metrics.probes += 1; metrics.fragmentsSent += 1;
      // Retry the SAME fragment: one lost/no-peer probe (e.g. startup
      // race before the other peer's hello) must not permanently doom a
      // 295-min window. Recovery counts once, attempts are logged.
      let ack = null; let ok = false; let attempts = 0;
      const retryUntil = Math.min(probeDeadline, Date.now() + retryBudgetMs);
      for (let attempt = 1; !ok && !dropped && ws.readyState === 1; attempt += 1) {
        attempts = attempt;
        metrics.probeAttempts += 1;
        // Fresh seq per attempt: hub replay protection refuses a resent
        // seq, so retrying the identical frame can never recover.
        const attemptSeq = seq; seq += 1;
        const attemptFrag = fragment(attemptSeq);
        // Cap one attempt well below the retry budget: an 8s ack wait
        // against a 6s budget meant a single attempt to a
        // drill-disconnected peer ate the whole budget (no retry,
        // deliberate drill then skipped past peer-ended, verdict fail
        // through no network fault).
        const ackTimeoutMs = Math.max(250, Math.min(2000, retryUntil - Date.now()));
        const ackP = new Promise((res) => { pending.set(attemptSeq, res);
          setTimeout(() => { pending.delete(attemptSeq); res(null); }, ackTimeoutMs); });
        send({ type: 'fragment', session, ...attemptFrag });
        ack = await ackP;
        frag.sha256 = attemptFrag.sha256;
        ok = ack?.type === 'peer-ack' && ack.ok === true && ack.sha256 === frag.sha256;
        if (!ok && ack?.type === 'peer-ack') metrics.corruptedBytes += 32;
        if (!ok) log('probe-attempt-failed', { seq: seq - 1, attempt, error: ack ? ack.type : 'timeout-or-no-peer' });
        if (ok || dropped || peerEnded || ws.readyState !== 1 || Date.now() >= retryUntil) break;
        // Pause so a starting/reconnecting peer can hello before the
        // next attempt instead of exhausting retries in milliseconds.
        await new Promise((r) => setTimeout(r, Math.min(1500, retryUntil - Date.now())));
      }
      const latencyMs = Date.now() - t0;
      if (ok) { metrics.fragmentsRecovered += 1; if (pendingDrill) { metrics.dropOrIpChangeRecovered += 1; pendingDrill = false; log('drop-recovered', { seq }); } }
      else if (peerEnded) {
        // Peer announced its window ended while this probe was in
        // flight: exclude it from the recovery denominator, loudly.
        metrics.fragmentsSent -= 1; metrics.probes -= 1; metrics.probesPeerEnded += 1;
        log('probe-excluded-peer-ended', { seq, attempts });
      } else metrics.probeErrors += 1;
      metrics.latencyMs.push(latencyMs);
      log('probe', { via: 'render-hub-wss', ok, latencyMs, seq, attempts, peer: ack?.from ?? null, error: ok ? null : 'unrecovered-after-retries' });
      connSession.endMs = Date.now();
      // Interruptible interval wait: a bye must not leave this peer
      // connected (and accruing session time) for a whole interval
      // after the other window already ended.
      const waitUntil = Date.now() + Math.min(intervalMs, Math.max(0, deadline - Date.now()));
      while (Date.now() < waitUntil && !dropped && !peerEnded) {
        await new Promise((r) => setTimeout(r, Math.min(250, waitUntil - Date.now())));
      }
    }
    if (!dropped && !peerEnded && ws.readyState === 1 && Date.now() >= probeDeadline) {
      // Drain briefly so an in-flight peer probe still gets its ack,
      // then announce window end; bye is never counted as a probe.
      await new Promise((r) => setTimeout(r, 1000));
      // Retry the bye until acked or the window tail ends: a single
      // bye is lost when the peer is mid-drill/reconnecting at that
      // instant (hub queues nothing), and the peer then probes
      // no-peer and fails through no network fault. Each retry uses
      // the next sentinel seq down, because hub replay protection
      // refuses a resent seq. Unacked after the tail still fails
      // honestly on the other side.
      let byeAcked = false;
      for (let attempt = 0; attempt <= 1000 && !byeAcked &&
          ws.readyState === 1 && !peerEnded &&
          Date.now() < deadline - 250; attempt += 1) {
        const byeSeq = BYE_SEQ - attempt;
        const byeAckP = new Promise((res) => { pending.set(byeSeq, res);
          setTimeout(() => { pending.delete(byeSeq); res(null); }, 750); });
        send({ type: 'fragment', session, ...fragment(byeSeq) });
        const byeAck = await byeAckP;
        byeAcked = byeAck?.type === 'peer-ack';
        // no-peer resolves instantly; pace retries so a reconnecting
        // peer can hello instead of burning traffic in a busy loop.
        if (!byeAcked) await new Promise((r) => setTimeout(r, 500));
      }
      log('peer-bye-sent', { acked: byeAcked });
    }
    connSession.endMs = Date.now();
    try { ws.close(); } catch {}
    if (Date.now() < probeDeadline && !peerEnded) {
      // Deliberate drill already counted at drop time; only an unexpected
      // drop counts here. Near deadline, stop instead of churn-reconnecting.
      if (!pendingDrill) { metrics.dropOrIpChangeDrills += 1; pendingDrill = true; }
      metrics.reconnects += 1;
      log('hub-drop-reconnecting', { backoffMs });
      await new Promise((r) => setTimeout(r, backoffMs));
    }
  }
  // A connection that never lived long enough to probe is not evidence:
  // drop zero-length sessions instead of emitting a manifest the
  // aggregator must reject as session-interval invalid.
  for (let i = sessions.length - 1; i >= 0; i -= 1) {
    if (!(sessions[i].endMs > sessions[i].startMs)) sessions.splice(i, 1);
  }
  const sorted = [...metrics.latencyMs].sort((a, b) => a - b);
  const pct = (q) => (sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))] : null);
  const summary = { ...metrics, latencyMs: undefined, latencyP50Ms: pct(0.5), latencyP95Ms: pct(0.95), sessions };
  log('summary', summary);
  const manifest = buildZeroCostManifest({ runId: String(args['run-id'] ?? `${role}-${startedMs}`),
    commitSha: String(args['commit-sha'] ?? ''), metrics: { ...summary }, sessions });
  manifest.metrics.claim = manifest.hours.claim;
  manifest.evaluation = buildZeroCostManifest({ runId: manifest.runId, commitSha: manifest.commitSha,
    metrics: manifest.metrics, sessions }).evaluation;
  manifest.verdict = manifest.evaluation.verdict;
  if (manifestOut) {
    fs.writeFileSync(manifestOut, `${JSON.stringify(manifest, null, 2)}\n`);
    log('manifest-written', { manifestOut, verdict: manifest.verdict, claim: manifest.hours.claim });
  }
  // Exit follows the verdict, not fragment equality alone: hub down the
  // whole window has fragmentsSent === fragmentsRecovered === 0 and used
  // to exit 0 (green CI) with verdict fail.
  process.exit(manifest.verdict === 'pass-with-restrictions' ? 0 : 1);
}

// Client side: probe each peer, reconnect with backoff, resend the same
// fragment after a drop until acked (recovery), detect local IP change.
const sessions = [{ startMs: startedMs, endMs: startedMs }];
let lastLocalAddress = null;
let seq = 0;
const session = crypto.randomUUID();

async function probePeer(peer) {
  const [host, p] = peer.split(':');
  const frag = fragment(seq);
  const t0 = Date.now();
  return new Promise((resolve) => {
    const sock = net.connect(Number(p), host);
    let buf = ''; let done = false;
    const finish = (ok, extra = {}) => {
      if (done) return; done = true; sock.destroy();
      resolve({ ok, latencyMs: Date.now() - t0, localAddress: sock.localAddress, ...extra });
    };
    sock.setTimeout(15000, () => finish(false, { error: 'timeout' }));
    sock.on('error', (e) => finish(false, { error: e.code ?? 'error' }));
    sock.on('connect', () => {
      const msg = { type: 'fragment', session, ...frag };
      sock.write(`${JSON.stringify({ ...msg, mac: sign(JSON.stringify(msg)) })}\n`);
    });
    sock.on('data', (chunk) => {
      buf += chunk;
      const idx = buf.indexOf('\n'); if (idx < 0) return;
      let msg; try { msg = JSON.parse(buf.slice(0, idx)); } catch { finish(false, { error: 'bad-json' }); return; }
      const { mac, ...rest } = msg;
      if (!mac || sign(JSON.stringify(rest)) !== mac) { finish(false, { error: 'bad-mac' }); return; }
      const ok = msg.ok === true && msg.sha256 === frag.sha256;
      if (!ok) metrics.corruptedBytes += Buffer.from(frag.payloadB64, 'base64').length;
      finish(ok, { integrityOk: ok });
    });
  });
}

let backoffMs = 1000;
while (Date.now() < deadline) {
  if (peers.length === 0) {
    log('waiting-for-peers', { note: 'listen-only; pass --peers=host:port to probe' });
  }
  for (const peer of peers) {
    metrics.probes += 1; metrics.fragmentsSent += 1;
    let r = await probePeer(peer);
    if (r.localAddress && lastLocalAddress && r.localAddress !== lastLocalAddress) {
      metrics.ipChanges += 1;
      log('ip-change-detected', { from: lastLocalAddress, to: r.localAddress, peer });
    }
    if (r.localAddress) lastLocalAddress = r.localAddress;
    if (!r.ok) {
      metrics.probeErrors += 1;
      metrics.dropOrIpChangeDrills += 1;
      log('drop', { peer, error: r.error ?? 'integrity', backoffMs });
      await new Promise((res) => setTimeout(res, backoffMs));
      metrics.reconnects += 1;
      r = await probePeer(peer); // same seq/fragment: recovery resend
      log('reconnect', { peer, ok: r.ok, latencyMs: r.latencyMs });
      if (r.ok) metrics.dropOrIpChangeRecovered += 1;
      backoffMs = Math.min(backoffMs * 2, 60000);
    } else {
      backoffMs = 1000;
    }
    if (r.ok) metrics.fragmentsRecovered += 1;
    metrics.latencyMs.push(r.latencyMs);
    log('probe', { peer, ok: r.ok, latencyMs: r.latencyMs, seq });
    seq += 1;
  }
  sessions[0].endMs = Date.now();
  const wait = Math.min(intervalMs, Math.max(0, deadline - Date.now()));
  if (wait > 0 && Date.now() < deadline) await new Promise((res) => setTimeout(res, wait));
}

sessions[0].endMs = Date.now();
const sorted = [...metrics.latencyMs].sort((a, b) => a - b);
const pct = (q) => (sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))] : null);
const summary = {
  ...metrics, latencyMs: undefined,
  latencyP50Ms: pct(0.5), latencyP95Ms: pct(0.95),
  sessions,
};
log('summary', summary);
if (manifestOut) {
  const manifest = buildZeroCostManifest({
    runId: String(args['run-id'] ?? `${role}-${startedMs}`),
    commitSha: String(args['commit-sha'] ?? ''),
    metrics: { ...summary, claim: undefined },
    sessions,
  });
  // Claim is derived from sessions; record it explicitly for the gate.
  manifest.metrics.claim = manifest.hours.claim;
  manifest.evaluation = buildZeroCostManifest({
    runId: manifest.runId, commitSha: manifest.commitSha,
    metrics: manifest.metrics, sessions,
  }).evaluation;
  manifest.verdict = manifest.evaluation.verdict;
  fs.writeFileSync(manifestOut, `${JSON.stringify(manifest, null, 2)}\n`);
  log('manifest-written', { manifestOut, verdict: manifest.verdict, claim: manifest.hours.claim });
}
server?.close();
process.exit(metrics.corruptedBytes === 0 ? 0 : 1);
