#!/usr/bin/env node
// Rig node CLI (docs/rig-3-hosts.md): --check validates config,
// profile and integrity without opening a socket; without it, the
// node listens on its public host:port, serves loopback health/
// metrics, joins the signed bootstrap seeds, and stays up.
// Config paths resolve relative to the config file's directory.
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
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
  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.on(signal, async () => { await rig.close(); process.exit(0); });
  }
} catch (error) {
  console.error(`rig node failed: ${error?.message ?? error}`);
  process.exit(1);
}
