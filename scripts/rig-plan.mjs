#!/usr/bin/env node
// Operator-side rig plan (docs/rig-3-hosts.md). Reads the operator
// identity key (offline, owner-only), genesis, and the hosts' public
// announcements; writes <out>/<name>/{config,trust,bootstrap}.json.
// Refuses to overwrite existing files. No node private key is read.
import { mkdirSync, readFileSync, writeFileSync, lstatSync } from 'node:fs';
import { join } from 'node:path';
import { planRig } from '../src/rig-plan.js';
import { identityFromPrivateKeyPem } from '../src/rig-node.js';

const arg = name => process.argv.find(a => a.startsWith(`--${name}=`))
  ?.slice(name.length + 3);
const [operatorKey, genesisPath, nodesPath, outDir] =
  ['operator-key', 'genesis', 'nodes', 'out'].map(arg);
if (!operatorKey || !genesisPath || !nodesPath || !outDir) {
  console.error('usage: node scripts/rig-plan.mjs --operator-key=<pem> --genesis=<json> --nodes=<json> --out=<dir> [--sequence=N] [--release-version=V]');
  process.exit(2);
}
try {
  const st = lstatSync(operatorKey);
  if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) {
    throw new Error('operator key must be owner-only (chmod 600)');
  }
  const plan = planRig({
    operatorIdentity: identityFromPrivateKeyPem(
      readFileSync(operatorKey, 'utf8')),
    genesis: JSON.parse(readFileSync(genesisPath, 'utf8')),
    nodes: JSON.parse(readFileSync(nodesPath, 'utf8')),
    sequence: Number(arg('sequence') ?? 1),
    releaseVersion: arg('release-version') ?? 'rig' });
  for (const node of plan) {
    const dir = join(outDir, node.name);
    mkdirSync(dir, { recursive: true });
    const write = (file, value) => writeFileSync(join(dir, file),
      `${JSON.stringify(value, null, 2)}\n`, { flag: 'wx' });
    write('config.json', node.config);
    write('trust-manifest.json', node.trustManifest);
    write('bootstrap-manifest.json', node.bootstrapManifest);
    console.log(`${node.name} ${node.host}:${node.port} ${node.nodeId}`);
  }
} catch (error) {
  console.error(`rig plan failed: ${error?.message ?? error}`);
  process.exit(1);
}
