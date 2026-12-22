// Rig plan: operator-side generation of the per-host configs and
// signed manifests for a 3-host testnet (docs/rig-3-hosts.md).
// The operator never holds node private keys: each host supplies its
// own signed peer announcement (public) plus name/host/port, and the
// plan refuses anything that would make the rig ambiguous or
// eclipse-prone -- fewer than 3 nodes, duplicate names/hosts/nodeIds,
// hosts sharing a /24 (or /64), private/loopback hosts, or an
// announcement that does not verify for the claimed endpoint.
// Output carries no key material; hosts add their own key files.
import { createBootstrapManifest } from './bootstrap-manifest.js';
import { createTrustManifest } from './trust-manifest.js';
import { classifyHost, verifyPeerAnnouncement }
  from './peer-discovery.js';
import { calculateNetworkId } from './protocol-genesis.js';
import { validateRigConfig } from './rig-node.js';

const fail = msg => { throw new TypeError(`rig plan: ${msg}`); };

export function planRig({ operatorIdentity, genesis, nodes,
  sequence = 1, ttlMs = 55 * 60_000, releaseVersion,
  requiredPaths = ['src/rig-node.js', 'scripts/rig-node.mjs'],
  healthPort = 47480 } = {}) {
  if (!operatorIdentity?.privateKey) fail('operatorIdentity is required');
  // Announcements inside the bootstrap manifest verify at dial time
  // and live at most 1 h, so a longer manifest TTL would be a lie:
  // re-plan (sequence + 1) before expiry instead.
  if (!Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > 3_600_000) {
    fail('ttlMs must be within the 1 h announcement lifetime');
  }
  if (!Number.isSafeInteger(sequence) || sequence < 0) {
    fail('sequence must be a non-negative safe integer');
  }
  if (!Array.isArray(nodes) || nodes.length < 3) {
    fail('at least 3 nodes on distinct hosts are required');
  }
  const seen = { name: new Set(), host: new Set(), nodeId: new Set(),
    subnet: new Set() };
  for (const n of nodes) {
    const addr = classifyHost(n?.host);
    if (!addr || addr.private) {
      fail(`${n?.name ?? '?'}: host must be a public IP literal`);
    }
    const v = verifyPeerAnnouncement(n.announcement);
    if (!v.ok) fail(`${n.name}: announcement refused: ${v.reason}`);
    if (n.announcement.host !== n.host || n.announcement.port !== n.port) {
      fail(`${n.name}: announcement endpoint does not match host/port`);
    }
    // The announcement is embedded in the bootstrap manifest: it must
    // outlive the manifest, or seeds expire mid-rig while the signed
    // manifest still claims validity.
    if (n.announcement.expiresAt < Date.now() + ttlMs) {
      fail(`${n.name}: announcement expires before the manifest TTL`);
    }
    for (const [kind, value] of [['name', n.name], ['host', n.host],
      ['nodeId', n.announcement.nodeId], ['subnet', addr.subnet]]) {
      if (seen[kind].has(value)) fail(`duplicate ${kind}: ${value}`);
      seen[kind].add(value);
    }
    if (n.announcement.nodeId === operatorIdentity.nodeId) {
      fail(`${n.name}: node identity must differ from the operator`);
    }
  }
  const networkId = calculateNetworkId(genesis).slice('zion:'.length);
  const ids = nodes.map(n => n.announcement.nodeId);
  return Object.freeze(nodes.map((n, i) => {
    const others = nodes.filter((_, j) => j !== i);
    const trustManifest = createTrustManifest({ operatorIdentity,
      networkId, sequence, ttlMs,
      trustedPeerIds: others.map(x => x.announcement.nodeId),
      relayNodeIds: others.map(x => x.announcement.nodeId) });
    const bootstrapManifest = createBootstrapManifest({ operatorIdentity,
      networkId, sequence, ttlMs,
      announcements: others.map(x => x.announcement) });
    const config = validateRigConfig({
      schemaVersion: 1, name: n.name, host: n.host, port: n.port,
      healthPort: n.healthPort ?? healthPort,
      pinnedOperatorNodeId: operatorIdentity.nodeId,
      trustMinSequence: sequence, bootstrapMinSequence: sequence,
      releaseVersion, requiredPaths,
      files: { identityKey: 'identity.key',
        mlDsaIdentityKey: 'identity-mldsa.key',
        mlKemIdentityKey: 'identity-mlkem.key', tlsKey: 'tls.key',
        tlsCert: 'tls.crt', tlsCa: 'ca.crt', genesis: 'genesis.json',
        trustManifest: 'trust-manifest.json',
        bootstrapManifest: 'bootstrap-manifest.json',
        integrityManifest: 'integrity-manifest.json',
        integrityPublicKey: 'integrity.pub' } });
    return Object.freeze({ name: n.name,
      nodeId: n.announcement.nodeId, host: n.host, port: n.port,
      config, trustManifest, bootstrapManifest });
  }));
}
