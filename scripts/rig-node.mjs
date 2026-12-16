#!/usr/bin/env node
// Rig node CLI (docs/rig-3-hosts.md): --check validates config,
// profile and integrity without opening a socket; without it, the
// node listens on its public host:port, serves loopback health/
// metrics, joins the signed bootstrap seeds, and stays up.
// Config paths resolve relative to the config file's directory.
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { loadRigNode } from '../src/rig-node.js';

const arg = name => process.argv.find(a => a.startsWith(`--${name}=`))
  ?.slice(name.length + 3);
const configPath = arg('config');
if (!configPath) {
  console.error('usage: node scripts/rig-node.mjs --config=<rig.json> [--check] [--root=<release-tree>]');
  process.exit(2);
}
try {
  const abs = resolve(configPath);
  const rig = loadRigNode(JSON.parse(readFileSync(abs, 'utf8')),
    { baseDir: dirname(abs), root: arg('root') ?? process.cwd() });
  if (process.argv.includes('--check')) {
    const verified = await rig.guard.verify();
    console.log(JSON.stringify({ ok: verified.ok, name: rig.config.name,
      nodeId: rig.identity.nodeId, host: rig.config.host,
      port: rig.config.port, integrity: verified,
      trustSequence: rig.profile.trustSequence,
      trustExpiresAt: rig.profile.trustExpiresAt,
      bootstrapSubnets: rig.profile.bootstrapSubnetCount }, null, 2));
    process.exit(verified.ok ? 0 : 1);
  }
  const { joined, metrics } = await rig.start();
  console.log(JSON.stringify({ event: 'rig-node-up', joined,
    ...metrics }));
  // Operator hot-apply: replace trust-manifest.json (renewal,
  // revocation or kill-switch, sequence+1) and send SIGHUP; the
  // node verifies and swaps without restart or refuses whole and
  // keeps the previous manifest. Persist the applied sequence as
  // the next config pin. No key material is read or logged here.
  process.on('SIGHUP', () => {
    try {
      const path = join(dirname(abs), rig.config.files.trustManifest);
      const result = rig.applyTrustManifest(
        JSON.parse(readFileSync(path, 'utf8')));
      console.log(JSON.stringify({ event: 'trust-manifest-apply',
        ok: result.ok, reason: result.reason ?? null,
        sequence: result.sequence,
        destroyedSessions: result.destroyedSessions ?? 0 }));
    } catch (error) {
      console.error(`trust manifest reload refused: ${error?.message ?? error}`);
    }
  });
  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.on(signal, async () => { await rig.close(); process.exit(0); });
  }
} catch (error) {
  console.error(`rig node failed: ${error?.message ?? error}`);
  process.exit(1);
}
