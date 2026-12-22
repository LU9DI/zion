// One testnet3 node process (see docs/testnet3-harness.md). Config and
// commands arrive as JSON lines on stdin -- identity/TLS private keys are
// never in argv or on disk -- and results leave as JSON lines on stdout.
// Loopback bind only: the public profile refuses loopback by design, so
// this child mirrors its forced safeguards (official genesis, mTLS
// identity binding, trust-manifest allowlist/revocations, subnet rate
// tier, relay allowlist + E2E) on 127.0.0.1. It is not a public node.
import { createInterface } from 'node:readline';
import { createBootstrapNode } from '../src/bootstrap-join.js';
import { PeerRateLimiter, hybridIdentityFromPrivateKeyPems }
  from '../src/peer-security.js';

const emit = obj => process.stdout.write(`${JSON.stringify(obj)}\n`);
const lines = createInterface({ input: process.stdin });
let node = null;
let config = null;
let relaySession = null;
const direct = { received: 0, bytes: 0, latenciesMs: [] };
const relayed = { received: 0, encrypted: 0, latenciesMs: [] };

// Valid official CHUNK_DATA segment (closed schema): transferId carries
// sentAt+seq in hex so the receiver can measure latency cross-process.
const benchPayload = (seq, payloadBytes) => ({
  type: 'CHUNK_DATA',
  transferId: Date.now().toString(16).padStart(16, '0') +
    seq.toString(16).padStart(16, '0'),
  requestId: 'b'.repeat(32), chunkId: 'a'.repeat(64),
  totalBytes: Math.max(33, payloadBytes), partIndex: 0, partCount: 1,
  data: Buffer.alloc(Math.max(33, payloadBytes), 120).toString('base64'),
});

async function start(cfg) {
  config = cfg;
  // Complete hybrid identity (issue #262); ids derived from the
  // private material, presented ids in config are not trusted.
  const identity = hybridIdentityFromPrivateKeyPems(cfg.identity);
  if (identity.nodeId !== cfg.identity.nodeId) {
    throw new Error('identity nodeId does not match key material');
  }
  const trusted = new Set(cfg.trustedPeerIds);
  node = createBootstrapNode({
    identity,
    bookOptions: {
      allowPrivateAddresses: true,
      authorizePeer: nodeId => trusted.has(nodeId),
      revokedNodeIds: cfg.revokedNodeIds,
    },
    transportOptions: {
      host: '127.0.0.1', port: 0,
      protocolGenesis: cfg.genesis, networkMode: 'official',
      integrityGuard: { async checkHealthy() {}, assertHealthy() {} },
      tlsOptions: cfg.tlsOptions, requireTlsIdentityBinding: true,
      requirePostQuantum: true,
      trustedPeerIds: cfg.trustedPeerIds,
      revokedNodeIds: cfg.revokedNodeIds,
      subnetRateLimiter: new PeerRateLimiter(
        { capacity: 512, refillPerSecond: 250 }),
      allowRelay: true,
    },
    relayOptions: cfg.serveRelay
      ? { serve: true, requireE2E: true,
          authorizeRegistration: nodeId =>
            cfg.relayRegistrantIds.includes(nodeId),
          revokedNodeIds: cfg.revokedNodeIds }
      : { requireE2E: true },
    onMessage: async message => {
      const p = message.payload;
      if (p?.type === 'CHUNK_DATA') {
        direct.received++;
        direct.bytes += typeof p.data === 'string' ? p.data.length : 0;
        const sentAt = parseInt(p.transferId?.slice(0, 16) ?? '', 16);
        if (Number.isFinite(sentAt) && sentAt > 0) {
          direct.latenciesMs.push(Math.max(0, Date.now() - sentAt));
        }
      }
    },
    onRelayMessage: async message => {
      const p = message.payload;
      if (p?.type === 'CHUNK_DATA') {
        relayed.received++;
        if (message.encrypted) relayed.encrypted++;
        const sentAt = parseInt(p.transferId?.slice(0, 16) ?? '', 16);
        if (Number.isFinite(sentAt) && sentAt > 0) {
          relayed.latenciesMs.push(Math.max(0, Date.now() - sentAt));
        }
      }
    },
  });
  const address = await node.listen();
  emit({ event: 'ready', name: cfg.name, nodeId: identity.nodeId,
    host: '127.0.0.1', port: address.port, pid: process.pid });
}

async function handle(cmd) {
  switch (cmd.cmd) {
    case 'join': {
      const r = await node.join(cmd.announcements, { timeoutMs: 5000 });
      return { ok: r.ok, learned: r.learned, offered: r.offered,
        bookSize: r.bookSize, failures: r.failures };
    }
    case 'dial': {
      const timingsMs = [];
      let ok = 0;
      const reasons = [];
      for (let i = 0; i < cmd.rounds; i++) {
        const t0 = performance.now();
        const r = await node.dialPeer(cmd.announcement,
          { timeoutMs: 5000 });
        timingsMs.push(performance.now() - t0);
        if (r.ok) { ok++; r.socket.destroy(); }
        else reasons.push(r.reason);
      }
      return { ok, attempts: cmd.rounds, timingsMs, reasons };
    }
    case 'direct-send': {
      const r = await node.dialPeer(cmd.announcement, { timeoutMs: 5000 });
      if (!r.ok) return { ok: false, reason: r.reason, sent: 0 };
      const t0 = performance.now();
      for (let seq = 0; seq < cmd.count; seq++) {
        node.transport.send(r.socket, benchPayload(seq, cmd.payloadBytes));
      }
      const sendMs = performance.now() - t0;
      // Wait for the kernel buffer to drain before destroying: a
      // fixed pause silently drops large bursts still queued.
      const deadline = Date.now() + 10_000;
      while (r.socket.writableLength > 0 && Date.now() < deadline) {
        await new Promise(res => setTimeout(res, 5));
      }
      r.socket.destroy();
      return { ok: true, sent: cmd.count, sendMs };
    }
    case 'relay-register': {
      const r = await node.registerWithRelay(cmd.announcement, {
        timeoutMs: 5000,
        authorizeRelay: nodeId => nodeId === cmd.announcement.nodeId,
      });
      if (r.ok) relaySession = r;
      return { ok: r.ok, reason: r.reason ?? null };
    }
    case 'relay-send': {
      if (!relaySession) return { ok: false, reason: 'no-session', sent: 0 };
      let sent = 0;
      const t0 = performance.now();
      for (let seq = 0; seq < cmd.count; seq++) {
        const r = await relaySession.send(cmd.toNodeId,
          benchPayload(seq, cmd.payloadBytes), { timeoutMs: 5000 });
        if (r.ok) sent++;
      }
      return { ok: sent === cmd.count, sent,
        sendMs: performance.now() - t0 };
    }
    case 'revoke': {
      node.transport.revokePeer(cmd.nodeId);
      node.book.revokePeer(cmd.nodeId);
      node.revokeRelayRegistration(cmd.nodeId);
      return { ok: true };
    }
    case 'kill-switch': {
      // Operator shutdown mirror: revoke every known peer and drop
      // relay registrations; admission then fails closed for all.
      for (const nodeId of cmd.nodeIds) {
        node.transport.revokePeer(nodeId);
        node.book.revokePeer(nodeId);
        node.revokeRelayRegistration(nodeId);
      }
      return { ok: true, revoked: cmd.nodeIds.length,
        connections: node.transport.connections.size };
    }
    case 'stats':
      return { ok: true, direct, relayed,
        relayStats: node.relayStats(), bookSize: node.book.size,
        connections: node.transport.connections.size };
    case 'shutdown':
      node.close();
      emit({ id: cmd.id, ok: true });
      process.exit(0);
      break;
    default:
      return { ok: false, reason: 'unknown-command' };
  }
}

for await (const line of lines) {
  if (!line.trim()) continue;
  let cmd;
  try { cmd = JSON.parse(line); } catch { continue; }
  try {
    if (!node) { await start(cmd); continue; }
    emit({ id: cmd.id, ...(await handle(cmd)) });
  } catch (error) {
    emit({ id: cmd.id ?? null, ok: false,
      reason: String(error?.message ?? error).slice(0, 200) });
    if (!node) process.exit(1);
  }
}
