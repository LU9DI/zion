// Rig bench: local 3-node measurement for the 3-host rig
// (docs/rig-3-hosts.md) -- join time, handshake/direct latency,
// direct throughput, and one-node failure (survivors keep delivering,
// the dead node refuses). Same loopback mirror as testnet3: profile
// validated with public addresses, live sockets on 127.0.0.1,
// ephemeral material deleted on exit. Numbers are loopback bounds,
// not WAN predictions; throughput is also capped by design
// (per-peer rate limiter burst 128, refill 100/s).
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createNodeIdentity } from './peer-security.js';
import { createPeerAnnouncement } from './peer-discovery.js';
import { validatePublicNetworkProfile } from './public-network-profile.js';
import { planRig } from './rig-plan.js';
import { Testnet3Child, ephemeralMaterial, PUBLIC_HOSTS, NAMES,
  summarizeMs, testnet3Genesis } from './testnet3-harness.js';

const waitFor = async (pred, ms, label) => {
  const start = Date.now();
  while (!(await pred())) {
    if (Date.now() - start > ms) throw new Error(`waitFor: ${label}`);
    await new Promise(r => setTimeout(r, 10));
  }
};

export async function runRigBench({ handshakeRounds = 5,
  directMessages = 30, throughputMessages = 100,
  throughputPayloadBytes = 65_536 } = {}) {
  const genesis = testnet3Genesis();
  const operator = createNodeIdentity();
  const identities = [0, 1, 2].map(() => createNodeIdentity());
  const dir = mkdtempSync(join(tmpdir(), 'zion-rig-bench-'));
  const children = [];
  try {
    const tls = ephemeralMaterial(dir, identities.map(i => i.nodeId));
    // The exact operator plan a real rig would ship, validated
    // per node through the public profile before any process starts.
    const plan = planRig({ operatorIdentity: operator, genesis,
      releaseVersion: 'rig-bench',
      nodes: identities.map((identity, i) => ({
        name: NAMES[i].replace('-relay', ''), host: PUBLIC_HOSTS[i],
        port: 47471 + i,
        announcement: createPeerAnnouncement({ identity,
          host: PUBLIC_HOSTS[i], port: 47471 + i, ttlMs: 3_600_000 }) })) });
    const guard = () => ({ async checkHealthy() {}, assertHealthy() {} });
    const profiles = plan.map((p, i) => validatePublicNetworkProfile({
      identity: identities[i], host: p.host, port: p.port,
      protocolGenesis: genesis, integrityGuard: guard(),
      tlsOptions: tls[i], trustManifest: p.trustManifest,
      trustMinSequence: p.config.trustMinSequence,
      bootstrapManifest: p.bootstrapManifest,
      bootstrapMinSequence: p.config.bootstrapMinSequence,
      pinnedOperatorNodeId: operator.nodeId, allowRelay: true }));
    for (let i = 0; i < 3; i++) {
      children.push(new Testnet3Child({
        name: NAMES[i],
        identity: { nodeId: identities[i].nodeId,
          publicKeyPem: identities[i].publicKeyPem,
          privateKeyPem: identities[i].privateKey.export(
            { type: 'pkcs8', format: 'pem' }).toString() },
        genesis, tlsOptions: tls[i],
        trustedPeerIds: profiles[i].trustedPeerIds,
        revokedNodeIds: profiles[i].revokedNodeIds,
        serveRelay: i === 1,
        relayRegistrantIds: i === 1 ? profiles[i].relayNodeIds : [] }));
    }
    const ready = await Promise.all(children.map(c => c.ready));
    const announcements = identities.map((identity, i) =>
      createPeerAnnouncement({ identity, host: '127.0.0.1',
        port: ready[i].port }));
    const others = i => announcements.filter((_, j) => j !== i);

    // Join time, per node, sequential for a clean reading.
    const joinMs = [];
    let joinOk = 0;
    for (let i = 0; i < 3; i++) {
      const t0 = performance.now();
      const r = await children[i].command(
        { cmd: 'join', announcements: others(i) });
      joinMs.push(Math.round((performance.now() - t0) * 100) / 100);
      if (r.ok) joinOk++;
    }

    const handshakeTimings = [];
    let handshakeOk = 0;
    for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) {
      if (i === j) continue;
      const r = await children[i].command({ cmd: 'dial',
        announcement: announcements[j], rounds: handshakeRounds });
      handshakeOk += r.ok;
      handshakeTimings.push(...r.timingsMs);
    }

    // Direct latency: mesh, 1 KiB.
    let directSent = 0;
    for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) {
      if (i === j) continue;
      const r = await children[i].command({ cmd: 'direct-send',
        announcement: announcements[j], count: directMessages,
        payloadBytes: 1024 });
      directSent += r.sent ?? 0;
    }
    const statsOf = async list => Promise.all(
      list.map(c => c.command({ cmd: 'stats' })));
    await waitFor(async () => (await statsOf(children))
      .reduce((n, s) => n + s.direct.received, 0) === directSent,
      5000, 'direct');
    let stats = await statsOf(children);
    const directReceived = stats.reduce((n, s) => n + s.direct.received, 0);
    const directLatencies = stats.flatMap(s => s.direct.latenciesMs);

    // Throughput: one directed pair, burst within the per-peer rate
    // budget; wall clock until the receiver counts every frame.
    const before = (await children[1].command({ cmd: 'stats' }))
      .direct.received;
    const t0 = performance.now();
    const burst = await children[0].command({ cmd: 'direct-send',
      announcement: announcements[1], count: throughputMessages,
      payloadBytes: throughputPayloadBytes });
    await waitFor(async () =>
      (await children[1].command({ cmd: 'stats' })).direct.received ===
        before + throughputMessages, 15_000, 'throughput');
    const throughputWallMs = performance.now() - t0;
    const payloadMiB = throughputMessages * throughputPayloadBytes / 2 ** 20;

    // One-node failure: kill node-c hard; survivors must keep
    // delivering and dials to the dead node must fail, not hang.
    children[2].kill();
    await new Promise(r => setTimeout(r, 200));
    const deadDial = await children[0].command({ cmd: 'dial',
      announcement: announcements[2], rounds: 2 }, 15_000);
    const survivorBefore = (await children[1].command({ cmd: 'stats' }))
      .direct.received;
    const survivorSend = await children[0].command({ cmd: 'direct-send',
      announcement: announcements[1], count: directMessages,
      payloadBytes: 1024 });
    await waitFor(async () =>
      (await children[1].command({ cmd: 'stats' })).direct.received ===
        survivorBefore + directMessages, 5000, 'survivor');
    stats = await statsOf(children.slice(0, 2));

    const report = {
      milestone: 'rig-bench-local-3-nodes',
      publicProfileValidated: profiles.length,
      planNodes: plan.map(p => ({ name: p.name, host: p.host,
        port: p.port })),
      join: { ok: joinOk, attempts: 3, msPerNode: joinMs,
        ms: summarizeMs(joinMs) },
      handshake: { ok: handshakeOk, attempts: 6 * handshakeRounds,
        ms: summarizeMs(handshakeTimings) },
      direct: { sent: directSent, received: directReceived,
        payloadBytes: 1024, latencyMs: summarizeMs(directLatencies) },
      throughput: { messages: throughputMessages,
        payloadBytes: throughputPayloadBytes, sent: burst.sent,
        wallMs: Math.round(throughputWallMs * 100) / 100,
        messagesPerSecond: Math.round(
          throughputMessages / (throughputWallMs / 1000)),
        payloadMiBPerSecond: Math.round(
          payloadMiB / (throughputWallMs / 1000) * 100) / 100,
        designCap: 'per-peer rate limiter burst 128, refill 100/s' },
      oneNodeFailure: { killed: NAMES[2],
        deadDialOk: deadDial.ok, deadDialAttempts: deadDial.attempts,
        survivorDirectSent: survivorSend.sent,
        survivorDirectReceived: directMessages },
      deltaFromPublic: [
        'loopback mirror: public addresses only in the signed plan',
        'ephemeral CA/operator/genesis, no-op integrity guard',
        'single host: no WAN latency, subnet diversity is addressing only',
      ],
    };
    report.gates = {
      profile3of3: profiles.length === 3,
      join3of3: joinOk === 3,
      handshakeAll: handshakeOk === 6 * handshakeRounds,
      directAll: directReceived === directSent && directSent > 0,
      throughputAll: burst.sent === throughputMessages,
      failureContained: deadDial.ok === 0 &&
        survivorSend.sent === directMessages,
    };
    report.ok = Object.values(report.gates).every(Boolean);
    return report;
  } finally {
    for (const c of children) c.kill();
    rmSync(dir, { recursive: true, force: true });
  }
}
