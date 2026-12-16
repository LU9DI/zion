// Testnet3 harness: measurable milestone toward a public 3-host testnet
// (docs/testnet3-harness.md). It validates the fail-closed public-network
// profile for 3 nodes with public addresses, then runs the same 3 nodes
// as separate local processes on loopback with the profile's forced
// safeguards mirrored (official genesis, mTLS identity binding, signed
// trust-manifest allowlist/revocations, subnet rate tier, relay
// allowlist + E2E) and measures join, handshake, direct delivery, relay
// delivery, revocation, and stranger refusal.
//
// The only delta from a public deployment is addressing: the profile
// refuses loopback/private binds by design, so live sockets bind
// 127.0.0.1 and dial loopback announcements while the signed bootstrap
// manifest carries the public addresses. Nothing here deploys, binds a
// public address, or defines a CA/host/operator: material is ephemeral
// (tmp dir, deleted on exit) and keys reach children over stdin only.
import { spawn, execFileSync } from 'node:child_process';
import { createServer } from 'node:net';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createNodeIdentity, PeerRateLimiter } from './peer-security.js';
import { PeerTransport } from './peer-transport.js';
import { createPeerAnnouncement } from './peer-discovery.js';
import { createBootstrapManifest } from './bootstrap-manifest.js';
import { createTrustManifest } from './trust-manifest.js';
import { calculateNetworkId } from './protocol-genesis.js';
import { createPublicNetworkNode, validatePublicNetworkProfile }
  from './public-network-profile.js';
import { decideDeliveryPath, simulateSybilEclipse,
  summarizeAvailability } from './alpha-stress.js';
import { evaluateCanaryCriteria } from './canary-criteria.js';

const NODE_SCRIPT = join(dirname(fileURLToPath(import.meta.url)),
  '..', 'scripts', 'testnet3-node.mjs');
// Distinct public /24s so the eclipse guard sees real subnet diversity.
const PUBLIC_HOSTS = ['45.33.10.11', '91.198.5.11', '185.60.216.11'];
const NAMES = ['node-a', 'node-b-relay', 'node-c', 'nat-d', 'nat-e',
  'canary-peer'];

export const testnet3Genesis = () => ({
  schemaVersion: 1, networkName: 'Zion testnet3 local', protocolMajor: 1,
  genesisTime: 1800000000, serialization: 'canonical-json-v1',
  crypto: { identity: 'Ed25519', signature: 'Ed25519', hash: 'SHA-256',
    aead: 'AES-256-GCM' },
  contentAddress: { algorithm: 'SHA-256', encoding: 'lowercase-hex' },
  erasureCoding: { algorithm: 'Reed-Solomon', dataShards: 10,
    parityShards: 20 },
  limits: { maxFrameBytes: 262144, maxMessageBytes: 262144,
    maxTtlMs: 600000, maxHops: 16 },
  replay: { maxClockSkewMs: 120000, nonceBytes: 32, retentionMs: 120000 },
  rules: { gossipIsDiscoveryOnly: true,
    localResourceLimitsAreAuthoritative: true,
    breakingChangesRequireNewNetwork: true },
});

export function summarizeMs(values) {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const at = q => sorted[Math.min(sorted.length - 1,
    Math.floor(q * sorted.length))];
  const round = v => Math.round(v * 100) / 100;
  return { min: round(sorted[0]), median: round(at(0.5)),
    p95: round(at(0.95)), max: round(sorted[sorted.length - 1]) };
}


// Correlated provider-failure stress (Claude rho/eclipse): 3 providers,
// one public node each. Gaussian-copula latent factor with correlation
// rho between providers, marginal down probability downProb per epoch.
// Deterministic (seeded PRNG): same numbers on every run. Eclipse reads
// off the same rig: a node's 2 bootstrap seeds sit on 2 distinct
// providers/subnets, so compromising/failing 1 provider can never
// eclipse it; isolation needs both seed providers down (prob. below).
function inverseNormalCdf(p) { // Acklam approximation
  const a = [-3.969683028665376e+01, 2.209460984245205e+02,
    -2.759285984469534e+02, 1.383577518672690e+02,
    -3.066479806614716e+01, 2.506628277459239e+00];
  const b = [-5.447609879822406e+01, 1.615858368580409e+02,
    -1.556989798598866e+02, 6.680131188771972e+01,
    -1.328068155288572e+01];
  const c = [-7.784894002430293e-03, -3.223964580411365e-01,
    -2.400758277161838e+00, -2.549732539343734e+00,
    4.374664141464968e+00, 2.938163982698783e+00];
  const d = [7.784695709041462e-03, 3.224671290700398e-01,
    2.445134137142996e+00, 3.754408661907416e+00];
  const plow = 0.02425;
  if (p < plow) {
    const q = Math.sqrt(-2 * Math.log(p));
    return (((((c[0]*q+c[1])*q+c[2])*q+c[3])*q+c[4])*q+c[5]) /
      ((((d[0]*q+d[1])*q+d[2])*q+d[3])*q+1);
  }
  if (p > 1 - plow) return -inverseNormalCdf(1 - p);
  const q = p - 0.5, r = q * q;
  return (((((a[0]*r+a[1])*r+a[2])*r+a[3])*r+a[4])*r+a[5]) * q /
    (((((b[0]*r+b[1])*r+b[2])*r+b[3])*r+b[4])*r+1);
}

export function simulateProviderCorrelation({
  trials = 20_000, downProb = 0.1, rhos = [0, 0.3, 0.6, 0.9],
  seed = 42 } = {}) {
  const threshold = inverseNormalCdf(downProb);
  const round = v => Math.round(v * 1e6) / 1e6;
  return rhos.map(rho => {
    let state = seed >>> 0;
    const rand = () => { // mulberry32
      state = (state + 0x6D2B79F5) >>> 0;
      let t = state;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const gauss = () => Math.sqrt(-2 * Math.log(rand() || 1e-12)) *
      Math.cos(2 * Math.PI * rand());
    let allDown = 0, atLeast2Up = 0, seedPairDown = 0;
    const down = [0, 0, 0], pairDown = [0, 0, 0];
    for (let t = 0; t < trials; t++) {
      const common = gauss();
      const isDown = [0, 1, 2].map(() =>
        Math.sqrt(rho) * common + Math.sqrt(1 - rho) * gauss() < threshold);
      isDown.forEach((d, i) => { if (d) down[i]++; });
      [[0,1],[0,2],[1,2]].forEach(([i,j], k) => {
        if (isDown[i] && isDown[j]) pairDown[k]++;
      });
      if (isDown.every(Boolean)) allDown++;
      if (isDown.filter(d => !d).length >= 2) atLeast2Up++;
      if (isDown[1] && isDown[2]) seedPairDown++; // node-a isolated
    }
    const pDown = down.map(n => n / trials);
    const empiricalRho = pairDown.map((n, k) => {
      const [i, j] = [[0,1],[0,2],[1,2]][k];
      return (n / trials - pDown[i] * pDown[j]) /
        Math.sqrt(pDown[i] * (1 - pDown[i]) * pDown[j] * (1 - pDown[j]));
    }).reduce((a, b) => a + b, 0) / 3;
    return { rho, trials, downProb,
      empiricalDownProb: round(pDown.reduce((a,b)=>a+b,0)/3),
      empiricalRho: round(empiricalRho),
      pAllProvidersDown: round(allDown / trials),
      pAtLeast2ProvidersUp: round(atLeast2Up / trials),
      pNodeIsolatedBothSeedsDown: round(seedPairDown / trials) };
  });
}

function ephemeralMaterial(dir, nodeIds) {
  const run = args => execFileSync('openssl', args,
    { cwd: dir, stdio: 'ignore' });
  const ec = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
    '-nodes'];
  run(['req', '-x509', ...ec, '-keyout', 'ca.key', '-out', 'ca.crt',
    '-subj', '/CN=Zion Testnet3 Ephemeral CA', '-days', '2',
    '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
  const ca = readFileSync(join(dir, 'ca.crt'), 'utf8');
  return nodeIds.map((nodeId, i) => {
    run(['req', '-new', ...ec, '-keyout', `leaf${i}.key`,
      '-out', `leaf${i}.csr`, '-subj', `/CN=${NAMES[i] ?? 'stranger'}`]);
    writeFileSync(join(dir, `leaf${i}.ext`),
      'basicConstraints=critical,CA:false\n' +
      'keyUsage=critical,digitalSignature\n' +
      'extendedKeyUsage=serverAuth,clientAuth\n' +
      `subjectAltName=IP:127.0.0.1,DNS:localhost,URI:zion:node:${nodeId}\n`);
    run(['x509', '-req', '-in', `leaf${i}.csr`, '-CA', 'ca.crt',
      '-CAkey', 'ca.key', '-CAcreateserial', '-out', `leaf${i}.crt`,
      '-days', '2', '-sha256', '-extfile', `leaf${i}.ext`]);
    return { key: readFileSync(join(dir, `leaf${i}.key`), 'utf8'),
      cert: readFileSync(join(dir, `leaf${i}.crt`), 'utf8'), ca };
  });
}

class Child {
  constructor(config) {
    this.name = config.name;
    this.seq = 0;
    this.pending = new Map();
    this.proc = spawn(process.execPath, [NODE_SCRIPT],
      { stdio: ['pipe', 'pipe', 'pipe'] });
    this.stderr = '';
    this.proc.stderr.on('data', d => { this.stderr += d; });
    this.exited = new Promise(res =>
      this.proc.once('exit', code => res(code)));
    this.ready = new Promise((resolve, reject) => {
      this.resolveReady = resolve;
      this.proc.once('exit', code => reject(new Error(
        `${this.name} exited (${code}): ${this.stderr.slice(0, 300)}`)));
    });
    this.ready.catch(() => {}); // churn kills are expected, not unhandled
    let buf = '';
    this.proc.stdout.on('data', d => {
      buf += d;
      let nl;
      while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl); buf = buf.slice(nl + 1);
        if (!line.trim()) continue;
        const msg = JSON.parse(line);
        if (msg.event === 'ready') this.resolveReady(msg);
        else if (this.pending.has(msg.id)) {
          this.pending.get(msg.id)(msg);
          this.pending.delete(msg.id);
        }
      }
    });
    this.proc.stdin.write(`${JSON.stringify(config)}\n`);
  }

  command(cmd, timeoutMs = 20_000) {
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(
        `${this.name} command ${cmd.cmd} timed out`)), timeoutMs);
      this.pending.set(id, msg => { clearTimeout(timer); resolve(msg); });
      this.proc.stdin.write(`${JSON.stringify({ id, ...cmd })}\n`);
    });
  }

  kill() { try { this.proc.kill('SIGKILL'); } catch {} }
}

const waitFor = async (pred, ms = 5000, label='') => {
  const start = Date.now();
  while (!(await pred())) {
    if (Date.now() - start > ms) throw new Error(`waitFor timed out: ${label}`);
    await new Promise(r => setTimeout(r, 25));
  }
};

export async function runTestnet3Harness({
  handshakeRounds = 5, directMessages = 30, relayMessages = 30,
  payloadBytes = 1024, soakEpochs = 72,
} = {}) {
  const startedAt = Date.now();
  const genesis = testnet3Genesis();
  const networkId = calculateNetworkId(genesis).slice('zion:'.length);
  const operator = createNodeIdentity();
  const identities = [createNodeIdentity(), createNodeIdentity(),
    createNodeIdentity()];
  const natIdentities = [createNodeIdentity(), createNodeIdentity()];
  const stranger = createNodeIdentity();
  // Admitted canary peer: proves revocation DURING the soak (admitted
  // before, revoked mid-soak, honest epochs unaffected).
  const canaryIdentity = createNodeIdentity();
  const dir = mkdtempSync(join(tmpdir(), 'zion-testnet3-'));
  const children = [];
  const natChildren = [];
  let natBlocker = null;
  let canaryChild = null;
  try {
    const tls = ephemeralMaterial(dir,
      [...identities.map(i => i.nodeId),
       ...natIdentities.map(i => i.nodeId), stranger.nodeId,
       canaryIdentity.nodeId]);
    const guard = () => ({ async checkHealthy() {}, assertHealthy() {} });
    // Per-node signed governance: each node trusts the other two; the
    // relay registrant allowlist lives on node-b, relay use on a/c.
    const trustFor = (i, sequence = 1, extra = {}) => createTrustManifest({
      operatorIdentity: operator, sequence, networkId,
      trustedPeerIds: [...identities.filter((_, j) => j !== i),
        ...natIdentities, canaryIdentity].map(x => x.nodeId),
      relayNodeIds: i === 1
        ? [identities[0].nodeId, identities[2].nodeId,
           ...natIdentities.map(x => x.nodeId)]
        : [identities[1].nodeId],
      revokedNodeIds: [stranger.nodeId], ...extra });
    const bootstrapFor = i => createBootstrapManifest({
      operatorIdentity: operator, networkId, sequence: 1,
      announcements: identities.map((identity, j) => ({ identity, j }))
        .filter(({ j }) => j !== i)
        .map(({ identity, j }) => createPeerAnnouncement(
          { identity, host: PUBLIC_HOSTS[j], port: 47471 + j })) });
    const profileOptions = i => ({
      identity: identities[i], host: PUBLIC_HOSTS[i], port: 47471 + i,
      protocolGenesis: genesis, integrityGuard: guard(),
      tlsOptions: tls[i], trustManifest: trustFor(i), trustMinSequence: 1,
      bootstrapManifest: bootstrapFor(i),
      pinnedOperatorNodeId: operator.nodeId, bootstrapMinSequence: 1,
      allowRelay: true });
    const profiles = identities.map((_, i) =>
      validatePublicNetworkProfile(profileOptions(i)));
    // Revocation governance proof: sequence 2 revoking node-c validates
    // for node-a (and sequence 1 would then be a rollback).
    const revokedTrust = trustFor(0, 2,
      { revokedNodeIds: [stranger.nodeId, identities[2].nodeId] });
    validatePublicNetworkProfile({ ...profileOptions(0),
      trustManifest: revokedTrust, trustMinSequence: 2,
      bootstrapManifest: createBootstrapManifest({
        operatorIdentity: operator, networkId, sequence: 1,
        announcements: [createPeerAnnouncement({ identity: identities[1],
          host: PUBLIC_HOSTS[1], port: 47472 })] }) });

    const childConfigs = [];
    for (let i = 0; i < 3; i++) {
      childConfigs.push({
        name: NAMES[i],
        identity: { nodeId: identities[i].nodeId,
          publicKeyPem: identities[i].publicKeyPem,
          privateKeyPem: identities[i].privateKey.export(
            { type: 'pkcs8', format: 'pem' }).toString() },
        genesis, tlsOptions: tls[i],
        trustedPeerIds: profiles[i].trustedPeerIds,
        revokedNodeIds: profiles[i].revokedNodeIds,
        serveRelay: i === 1,
        relayRegistrantIds: i === 1 ? profiles[i].relayNodeIds : [],
      });
      children.push(new Child(childConfigs[i]));
    }
    for (let i = 0; i < 2; i++) {
      natChildren.push(new Child({
        name: NAMES[3 + i],
        identity: { nodeId: natIdentities[i].nodeId,
          publicKeyPem: natIdentities[i].publicKeyPem,
          privateKeyPem: natIdentities[i].privateKey.export(
            { type: 'pkcs8', format: 'pem' }).toString() },
        genesis, tlsOptions: tls[3 + i],
        trustedPeerIds: [...identities,
          natIdentities[1 - i]].map(x => x.nodeId),
        revokedNodeIds: [stranger.nodeId],
        serveRelay: false, relayRegistrantIds: [],
      }));
    }
    canaryChild = new Child({
      name: NAMES[5],
      identity: { nodeId: canaryIdentity.nodeId,
        publicKeyPem: canaryIdentity.publicKeyPem,
        privateKeyPem: canaryIdentity.privateKey.export(
          { type: 'pkcs8', format: 'pem' }).toString() },
      genesis, tlsOptions: tls[6],
      trustedPeerIds: identities.map(x => x.nodeId),
      revokedNodeIds: [stranger.nodeId],
      serveRelay: false, relayRegistrantIds: [],
    });
    const ready = await Promise.all(children.map(c => c.ready));
    const natReady = await Promise.all(natChildren.map(c => c.ready));
    const announcements = identities.map((identity, i) =>
      createPeerAnnouncement({ identity, host: '127.0.0.1',
        port: ready[i].port }));
    const others = i => announcements.filter((_, j) => j !== i);

    const joinResults = await Promise.all(children.map((c, i) =>
      c.command({ cmd: 'join', announcements: others(i) })));

    const handshakeTimings = [];
    let handshakeOk = 0;
    for (let i = 0; i < 3; i++) {
      for (let j = 0; j < 3; j++) {
        if (i === j) continue;
        const r = await children[i].command({ cmd: 'dial',
          announcement: announcements[j], rounds: handshakeRounds });
        handshakeOk += r.ok;
        handshakeTimings.push(...r.timingsMs);
      }
    }
    const handshakeAttempts = 6 * handshakeRounds;

    // Direct mesh delivery: every directed pair sends directMessages.
    let directSent = 0;
    for (let i = 0; i < 3; i++) {
      for (let j = 0; j < 3; j++) {
        if (i === j) continue;
        const r = await children[i].command({ cmd: 'direct-send',
          announcement: announcements[j], count: directMessages,
          payloadBytes });
        directSent += r.sent ?? 0;
      }
    }
    await waitFor(async () => {
      const stats = await Promise.all(
        children.map(c => c.command({ cmd: 'stats' })));
        return stats.reduce((n, s) => n + s.direct.received, 0) ===
        directSent;
    }, 5000, 'direct');
    let stats = await Promise.all(
      children.map(c => c.command({ cmd: 'stats' })));
    const directReceived = stats.reduce((n, s) => n + s.direct.received, 0);
    const directLatencies = stats.flatMap(s => s.direct.latenciesMs);

    // Relay: a and c register with b (allowlist + E2E), a -> c via b.
    const registrations = await Promise.all([0, 2].map(i =>
      children[i].command({ cmd: 'relay-register',
        announcement: announcements[1] })));
    const relaySend = await children[0].command({ cmd: 'relay-send',
      toNodeId: identities[2].nodeId, count: relayMessages,
      payloadBytes });
    await waitFor(async () => {
      const s = await children[2].command({ cmd: 'stats' });
      return s.relayed.received === relayMessages;
    }, 5000, 'relay');
    stats = await Promise.all(children.map(c => c.command({ cmd: 'stats' })));
    const relayStats = stats[1].relayStats;

    // Stranger probe: valid CA cert bound to an untrusted+revoked
    // identity must not be admitted by node-a.
    const strangerTransport = new PeerTransport({
      identity: stranger, host: '127.0.0.1', port: 0,
      protocolGenesis: genesis, networkMode: 'official',
      integrityGuard: guard(), tlsOptions: tls[5],
      requireTlsIdentityBinding: true,
      subnetRateLimiter: new PeerRateLimiter(
        { capacity: 512, refillPerSecond: 250 }) });
    let strangerAdmitted = 0;
    const strangerAttempts = 3;
    for (let i = 0; i < strangerAttempts; i++) {
      try {
        const socket = await strangerTransport.connect(
          '127.0.0.1', ready[0].port);
        strangerAdmitted +=
          await strangerTransport.waitAuthenticated(socket,
            { timeoutMs: 1000 }) ? 1 : 0;
        socket.destroy();
      } catch { /* refused at TLS/handshake: also not admitted */ }
    }

    // Canary peer admitted before the soak (control-plane proof).
    await canaryChild.ready;
    const canaryJoin = await canaryChild.command(
      { cmd: 'join', announcements: [announcements[0]] });
    const canaryPreDial = await canaryChild.command(
      { cmd: 'dial', announcement: announcements[0], rounds: 1 });

    // 72h-equivalent accelerated soak (canary gate, docs/canary-72h.md):
    // one epoch = one simulated hour (handshake + 2 direct + 1 relay,
    // fresh sockets), epochs back-to-back. Unlike a quiet soak, faults
    // are injected DURING it: stranger probes every 12 epochs, SIGKILL
    // + restart of node-c at 1/3 (churn), revocation of the admitted
    // canary peer at 2/3. Honest epochs must stay 100% throughout.
    // This measures per-epoch success under churn, not 72h of
    // wall-clock ageing (leases/clocks/certificates stay real-time).
    const soakStarted = Date.now();
    let soakDialOk = 0, soakDirectSent = 0, soakRelaySent = 0;
    let soakEpochsOk = 0;
    let soakStrangerAttempts = 0, soakStrangerAdmitted = 0;
    let soakChurn = null, soakRevocation = null;
    let directReceivedOffset = 0, relayReceivedOffset = 0;
    const churnEpoch = Math.max(1, Math.floor(soakEpochs / 3));
    const revokeEpoch = Math.max(churnEpoch + 1,
      Math.floor(2 * soakEpochs / 3));
    const probeEvery = Math.max(1, Math.floor(soakEpochs / 12));
    for (let epoch = 0; epoch < soakEpochs; epoch++) {
      const target = epoch % 2 === 0 ? 1 : 2;
      const dial = await children[0].command({ cmd: 'dial',
        announcement: announcements[target], rounds: 1 });
      soakDialOk += dial.ok;
      const direct = await children[0].command({ cmd: 'direct-send',
        announcement: announcements[target], count: 2, payloadBytes });
      soakDirectSent += direct.sent;
      const relay = await children[0].command({ cmd: 'relay-send',
        toNodeId: identities[2].nodeId, count: 1, payloadBytes });
      soakRelaySent += relay.sent;
      if (dial.ok === 1 && direct.sent === 2 && relay.sent === 1) {
        soakEpochsOk++;
      }
      if ((epoch + 1) % probeEvery === 0) {
        soakStrangerAttempts++;
        try {
          const socket = await strangerTransport.connect(
            '127.0.0.1', ready[0].port);
          soakStrangerAdmitted +=
            await strangerTransport.waitAuthenticated(socket,
              { timeoutMs: 1000 }) ? 1 : 0;
          socket.destroy();
        } catch { /* refused: not admitted */ }
      }
      if (epoch + 1 === churnEpoch) {
        const before = await children[2].command({ cmd: 'stats' });
        directReceivedOffset += before.direct.received;
        relayReceivedOffset += before.relayed.received;
        const churnAt = Date.now();
        children[2].kill();
        await children[2].exited;
        const dead = await children[0].command({ cmd: 'dial',
          announcement: announcements[2], rounds: 1 });
        children[2] = new Child(childConfigs[2]);
        const ready2 = await children[2].ready;
        announcements[2] = createPeerAnnouncement(
          { identity: identities[2], host: '127.0.0.1',
            port: ready2.port });
        const rejoin = await children[2].command({ cmd: 'join',
          announcements: [announcements[0], announcements[1]] });
        const redial = await children[0].command({ cmd: 'dial',
          announcement: announcements[2], rounds: 1 });
        await children[2].command({ cmd: 'relay-register',
          announcement: announcements[1] });
        soakChurn = { epoch: epoch + 1, deadDialOk: dead.ok,
          rejoinOk: rejoin.ok, redialOk: redial.ok,
          reconnectMs: Date.now() - churnAt,
          recovered: dead.ok === 0 && rejoin.ok === true &&
            redial.ok === 1 };
      }
      if (epoch + 1 === revokeEpoch) {
        await children[0].command({ cmd: 'revoke',
          nodeId: canaryIdentity.nodeId });
        const post = await canaryChild.command({ cmd: 'dial',
          announcement: announcements[0], rounds: 2 });
        soakRevocation = { epoch: epoch + 1,
          preRevokeDialOk: canaryPreDial.ok,
          postRevokeDialAttempts: post.attempts,
          postRevokeDialOk: post.ok,
          effective: canaryPreDial.ok === 1 && post.ok === 0 };
      }
    }
    strangerTransport.close();
    await waitFor(async () => {
      const s = await Promise.all(children.map(c =>
        c.command({ cmd: 'stats' })));
      return s.reduce((n, x) => n + x.direct.received, 0) ===
          directReceived + soakDirectSent - directReceivedOffset &&
        s[2].relayed.received ===
          relayMessages + soakRelaySent - relayReceivedOffset;
    }, 10_000, 'soak');
    const soakWallMs = Date.now() - soakStarted;

    // 2 NAT clients (alpha rig): outbound dial + relay registration
    // work, inbound direct dial to the NAT-announced endpoint is
    // blocked (gateway drops it: no port forwarding), relay D->E via
    // node-b delivers E2E. Simulation of addressing only -- same
    // safeguards, no real NAT/CGNAT.
    const natJoin = await Promise.all(natChildren.map(c =>
      c.command({ cmd: 'join', announcements: [announcements[1]] })));
    const natOutbound = await Promise.all(natChildren.map(c =>
      c.command({ cmd: 'dial', announcement: announcements[0],
        rounds: 2 })));
    natBlocker = createServer(socket => socket.destroy());
    await new Promise(res => natBlocker.listen(0, '127.0.0.1', res));
    const natAnnouncements = natIdentities.map(identity =>
      createPeerAnnouncement({ identity, host: '127.0.0.1',
        port: natBlocker.address().port }));
    const natInbound = await children[0].command({ cmd: 'dial',
      announcement: natAnnouncements[0], rounds: 2 });
    const natRegistrations = await Promise.all(natChildren.map(c =>
      c.command({ cmd: 'relay-register',
        announcement: announcements[1] })));
    const natRelaySend = await natChildren[0].command({
      cmd: 'relay-send', toNodeId: natIdentities[1].nodeId,
      count: relayMessages, payloadBytes });
    await waitFor(async () => {
      const s = await natChildren[1].command({ cmd: 'stats' });
      return s.relayed.received === relayMessages;
    }, 5000, 'nat-relay');
    const natStats = await natChildren[1].command({ cmd: 'stats' });
    // NAT fallback chain, measured end to end: inbound direct to the
    // NAT endpoint already failed above, the decision is relay (no
    // hole punching exists to attempt), and relay delivery succeeds.
    const fallbackDecision = decideDeliveryPath({
      natClassification: 'outbound-only-relay-required',
      directReachable: natInbound.ok > 0, relayAvailable: true });
    const fallbackCount = 5;
    const fallbackSend = await natChildren[0].command({
      cmd: 'relay-send', toNodeId: natIdentities[1].nodeId,
      count: fallbackCount, payloadBytes });
    await waitFor(async () => {
      const st = await natChildren[1].command({ cmd: 'stats' });
      return st.relayed.received === relayMessages + fallbackCount;
    }, 5000, 'nat-fallback');
    const fallbackStats = await natChildren[1].command({ cmd: 'stats' });

    // Churn: SIGKILL node-c, dials fail, restart the same identity
    // (new port/announcement), rejoin, direct + relay recover.
    // Reconnection time is kill-to-authenticated-dial.
    const churnStart = Date.now();
    children[2].kill();
    await children[2].exited;
    const deadDial = await children[0].command({ cmd: 'dial',
      announcement: announcements[2], rounds: 1 });
    children[2] = new Child(childConfigs[2]);
    const cReady2 = await children[2].ready;
    announcements[2] = createPeerAnnouncement(
      { identity: identities[2], host: '127.0.0.1', port: cReady2.port });
    const cRejoin = await children[2].command({ cmd: 'join',
      announcements: [announcements[0], announcements[1]] });
    const cRedial = await children[0].command({ cmd: 'dial',
      announcement: announcements[2], rounds: 2 });
    const churnReconnectMs = Date.now() - churnStart;
    await children[2].command({ cmd: 'relay-register',
      announcement: announcements[1] });
    const churnRelay = await children[0].command({ cmd: 'relay-send',
      toNodeId: identities[2].nodeId, count: 1, payloadBytes });
    await waitFor(async () => {
      const st = await children[2].command({ cmd: 'stats' });
      return st.relayed.received === 1;
    }, 5000, 'churn-relay');

    // Relay churn: SIGKILL the relay (node-b); direct a<->c still
    // works (availability without relay), restart b, both re-register,
    // relay delivery recovers.
    const relayChurnStart = Date.now();
    children[1].kill();
    await children[1].exited;
    const directDuringRelayLoss = await children[0].command(
      { cmd: 'dial', announcement: announcements[2], rounds: 2 });
    children[1] = new Child(childConfigs[1]);
    const bReady2 = await children[1].ready;
    announcements[1] = createPeerAnnouncement(
      { identity: identities[1], host: '127.0.0.1', port: bReady2.port });
    const reRegistrations = await Promise.all([0, 2].map(i =>
      children[i].command({ cmd: 'relay-register',
        announcement: announcements[1] })));
    const relayRecoverySend = await children[0].command(
      { cmd: 'relay-send', toNodeId: identities[2].nodeId, count: 1,
        payloadBytes });
    await waitFor(async () => {
      const st = await children[2].command({ cmd: 'stats' });
      return st.relayed.received === 2;
    }, 5000, 'relay-recovery');
    const relayReconnectMs = Date.now() - relayChurnStart;

    const sybilEclipse = simulateSybilEclipse();
    const providerCorrelation = simulateProviderCorrelation();

    // Revocation: node-a revokes node-c live; c's dials must then fail.
    await children[0].command({ cmd: 'revoke',
      nodeId: identities[2].nodeId });
    await children[1].command({ cmd: 'revoke',
      nodeId: identities[2].nodeId });
    const postRevoke = await children[2].command({ cmd: 'dial',
      announcement: announcements[0], rounds: 3 });

    // Kill-switch: an empty-trusted manifest cannot be created and a
    // public transport refuses an empty allowlist, so the operator
    // shutdown manifest is trusted=[operator] + relay=[] + every peer
    // revoked, hot-applied (construction with it fails closed because
    // bootstrap seeds are untrusted -- restart stays shut). Proven on
    // a constructed public node and live on node-a.
    let emptyTrustRefused = false;
    try {
      createTrustManifest({ operatorIdentity: operator, sequence: 3,
        networkId, trustedPeerIds: [] });
    } catch { emptyTrustRefused = true; }
    const killManifest = createTrustManifest({
      operatorIdentity: operator, sequence: 3, networkId,
      trustedPeerIds: [operator.nodeId], relayNodeIds: [],
      revokedNodeIds: [stranger.nodeId, canaryIdentity.nodeId,
        ...identities.slice(1).map(x => x.nodeId),
        ...natIdentities.map(x => x.nodeId)] });
    const publicNode = createPublicNetworkNode(profileOptions(0));
    const killApplied = publicNode.applyTrustManifest(killManifest);
    const killRelayAuthorized =
      publicNode.relayAuthorizeRegistration(identities[1].nodeId);
    let killConstructionRefused = false;
    try {
      validatePublicNetworkProfile({ ...profileOptions(0),
        trustManifest: killManifest, trustMinSequence: 3 });
    } catch { killConstructionRefused = true; }
    publicNode.transport.close();
    await children[0].command({ cmd: 'kill-switch',
      nodeIds: [...identities.slice(1).map(x => x.nodeId),
        ...natIdentities.map(x => x.nodeId),
        canaryIdentity.nodeId] });
    const postKillDial = await children[1].command({ cmd: 'dial',
      announcement: announcements[0], rounds: 2 });

    // Availability over non-chaos authenticated dials (handshake +
    // soak + NAT outbound + recovery redials); chaos failures are
    // reported in churn, not averaged into the denominator.
    const availability = summarizeAvailability({
      attempts: handshakeAttempts + soakEpochs + 4 + cRedial.attempts +
        directDuringRelayLoss.attempts,
      successes: handshakeOk + soakDialOk +
        natOutbound.reduce((n, r) => n + r.ok, 0) + cRedial.ok +
        directDuringRelayLoss.ok,
      reconnectionsMs: [churnReconnectMs, relayReconnectMs],
      authAttempts: handshakeAttempts + strangerAttempts +
        soakStrangerAttempts,
      authSuccesses: handshakeOk,
      authRefusals: strangerAttempts - strangerAdmitted +
        soakStrangerAttempts - soakStrangerAdmitted });

    const controlPlaneAttempts = 3 + handshakeAttempts + 2 +
      soakEpochs + 1;
    const controlPlaneOk = joinResults.filter(r => r.ok).length +
      handshakeOk + registrations.filter(r => r.ok).length +
      soakDialOk + canaryPreDial.ok;
    const canary = evaluateCanaryCriteria({
      controlPlaneAttempts, controlPlaneOk,
      soakEpochs, soakEpochsOk,
      reconnectionsMs: [soakChurn?.reconnectMs, churnReconnectMs,
        relayReconnectMs].filter(v => Number.isFinite(v)),
      unauthenticatedAdmitted: strangerAdmitted + soakStrangerAdmitted,
      churnRecoveredDuringSoak: soakChurn?.recovered === true,
      revocationEffectiveDuringSoak: soakRevocation?.effective === true,
    });

    const report = {
      milestone: 'testnet3-local-3-public+2-nat',
      nodes: 3, natClients: 2,
      processes: children.length + natChildren.length + 1,
      publicProfileValidated: profiles.length,
      bootstrapSubnetsPerNode: profiles.map(p => p.bootstrapSubnetCount),
      trustSequences: profiles.map(p => p.trustSequence),
      join: { attempts: 3,
        ok: joinResults.filter(r => r.ok).length,
        bookSizes: joinResults.map(r => r.bookSize) },
      handshake: { attempts: handshakeAttempts, ok: handshakeOk,
        ms: summarizeMs(handshakeTimings) },
      direct: { sent: directSent, received: directReceived,
        payloadBytes, latencyMs: summarizeMs(directLatencies) },
      relay: { registrations: registrations.filter(r => r.ok).length,
        sent: relaySend.sent, received: stats[2].relayed.received,
        encryptedReceived: stats[2].relayed.encrypted,
        latencyMs: summarizeMs(stats[2].relayed.latenciesMs),
        relayStats },
      stranger: { attempts: strangerAttempts, admitted: strangerAdmitted },
      soak72h: { simulatedHours: soakEpochs, epochs: soakEpochs,
        dialOk: soakDialOk, directSent: soakDirectSent,
        relaySent: soakRelaySent, wallMs: soakWallMs,
        accelerationFactor: Math.round(soakEpochs * 3_600_000 /
          Math.max(1, soakWallMs)),
        epochsOk: soakEpochsOk,
        directShare: soakDirectSent /
          Math.max(1, soakDirectSent + soakRelaySent),
        relayShare: soakRelaySent /
          Math.max(1, soakDirectSent + soakRelaySent),
        strangerProbes: { attempts: soakStrangerAttempts,
          admitted: soakStrangerAdmitted },
        churnDuringSoak: soakChurn,
        revocationDuringSoak: soakRevocation },
      canary72h: { ...canary,
        controlPlane: { attempts: controlPlaneAttempts,
          ok: controlPlaneOk },
        canaryPeerJoinOk: canaryJoin.ok },
      nat: { clients: 2,
        joinOk: natJoin.filter(r => r.ok).length,
        outboundDialOk: natOutbound.reduce((n, r) => n + r.ok, 0),
        outboundDialAttempts: 4,
        inboundDirectAttempts: natInbound.attempts,
        inboundDirectOk: natInbound.ok,
        relayRegistrations: natRegistrations.filter(r => r.ok).length,
        relaySent: natRelaySend.sent,
        relayReceived: natStats.relayed.received,
        relayEncryptedReceived: natStats.relayed.encrypted },
      natFallback: { decision: fallbackDecision,
        directAttempts: natInbound.attempts, directOk: natInbound.ok,
        relaySent: fallbackSend.sent,
        relayReceivedTotal: fallbackStats.relayed.received,
        relayEncryptedTotal: fallbackStats.relayed.encrypted },
      churn: { killedNode: 'node-c', deadDialOk: deadDial.ok,
        deadDialAttempts: deadDial.attempts, rejoinOk: cRejoin.ok,
        redialOk: cRedial.ok, redialAttempts: cRedial.attempts,
        reconnectMs: churnReconnectMs, relayAfterRestartSent:
          churnRelay.sent },
      relayChurn: { killedNode: 'node-b-relay',
        directDuringRelayLossOk: directDuringRelayLoss.ok,
        directDuringRelayLossAttempts: directDuringRelayLoss.attempts,
        reRegistrations: reRegistrations.filter(r => r.ok).length,
        relayAfterRestartSent: relayRecoverySend.sent,
        reconnectMs: relayReconnectMs },
      sybilEclipse,
      killSwitch: { emptyTrustManifestRefused: emptyTrustRefused,
        hotApplied: killApplied.ok, sequence: killApplied.sequence,
        trustedAfter: killApplied.trustedPeerIds,
        relayAfter: killApplied.relayNodeIds,
        relayRegistrationAuthorizedAfter: killRelayAuthorized,
        constructionWithKillManifestRefused: killConstructionRefused,
        livePostKillDialAttempts: postKillDial.attempts,
        livePostKillDialOk: postKillDial.ok },
      availability,
      providerCorrelation,
      eclipse: { providers: 3, seedsPerNode: 2,
        maxSeedsPerSubnet: 1, minProvidersToEclipse: 2,
        seedShareIfOneProviderCompromised: 0.5 },
      revocation: { trustManifestSequence2Validated: true,
        postRevokeDialAttempts: postRevoke.attempts,
        postRevokeDialOk: postRevoke.ok,
        postRevokeReasons: postRevoke.reasons },
      durationMs: Date.now() - startedAt,
      deltaFromPublic: [
        'live bind/dial on 127.0.0.1 (profile refuses loopback; ' +
          'public addresses exist only in the signed bootstrap manifest)',
        'ephemeral CA/operator/genesis, no-op integrity guard',
        'single host: NAT is simulated addressing (inbound drop), no real NAT/CGNAT, WAN latency, or live subnet diversity',
        '72h soak is accelerated epochs (fresh-socket churn), not wall-clock ageing',
      ],
      blockersOnlyLucas: [
        'CA/issuer for zion:node:<nodeId> bindings',
        '3 public hosts/domains and operator pin',
        'bootstrap/relay governance and public-default decision',
      ],
    };
    report.gates = {
      profile3of3: report.publicProfileValidated === 3 &&
        report.bootstrapSubnetsPerNode.every(n => n === 2),
      join3of3: report.join.ok === 3,
      handshakeAll: handshakeOk === handshakeAttempts,
      directAll: directReceived === directSent && directSent > 0,
      relayAll: report.relay.registrations === 2 &&
        report.relay.received === relayMessages &&
        report.relay.encryptedReceived === relayMessages,
      strangerRefused: strangerAdmitted === 0,
      revocationEffective: postRevoke.ok === 0,
      soakAll: soakDialOk === soakEpochs &&
        soakDirectSent === 2 * soakEpochs &&
        soakRelaySent === soakEpochs,
      natAll: report.nat.joinOk === 2 &&
        report.nat.outboundDialOk === 4 &&
        report.nat.inboundDirectOk === 0 &&
        report.nat.relayRegistrations === 2 &&
        report.nat.relayReceived === relayMessages &&
        report.nat.relayEncryptedReceived === relayMessages,
      natFallbackAll: fallbackDecision.path === 'relay-fallback' &&
        fallbackDecision.holePunchAttempted === false &&
        fallbackSend.sent === fallbackCount &&
        fallbackStats.relayed.received ===
          relayMessages + fallbackCount,
      churnRecovery: deadDial.ok === 0 && cRejoin.ok === true &&
        cRedial.ok === cRedial.attempts && churnRelay.sent === 1,
      relayChurnRecovery: directDuringRelayLoss.ok ===
          directDuringRelayLoss.attempts &&
        reRegistrations.every(r => r.ok) &&
        relayRecoverySend.sent === 1,
      sybilAllowlist: sybilEclipse[3].acceptedSybil === 0 &&
        sybilEclipse[3].honestRetained === 2 &&
        sybilEclipse[0].acceptedSybil === 4 &&
        sybilEclipse[1].acceptedSybil === 32 &&
        sybilEclipse[2].acceptedSybil === 200,
      killSwitchAll: emptyTrustRefused && killApplied.ok &&
        killApplied.trustedPeerIds.length === 1 &&
        killApplied.relayNodeIds.length === 0 &&
        killRelayAuthorized === false && killConstructionRefused &&
        postKillDial.ok === 0,
      availabilityAll: availability.availability === 1 &&
        availability.authUnaccounted === 0 &&
        availability.authRefusals ===
          strangerAttempts + soakStrangerAttempts,
      canary72h: canary.pass === true,
      rhoStress: providerCorrelation[3].pAllProvidersDown >
          providerCorrelation[0].pAllProvidersDown &&
        providerCorrelation[3].empiricalRho >
          providerCorrelation[0].empiricalRho + 0.3,
    };
    report.ok = Object.values(report.gates).every(Boolean);
    return report;
  } finally {
    for (const c of [...children, ...natChildren, canaryChild]) c?.kill();
    natBlocker?.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

// Internal reuse for the rig bench (src/rig-bench.js): same ephemeral
// material and loopback child processes, no new trust surface.
export { Child as Testnet3Child, ephemeralMaterial, PUBLIC_HOSTS, NAMES };
