// Worker for test/chunk-lease-lock.test.js (L1/L3). Modes:
//   repair <catalogRoot> <storeRoot> <peersFile> <chunkId> <countFile>
//   hold-lease <catalogRoot> <chunkId>   (prints READY, then sleeps)
import { appendFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { ReplicaCatalog } from '../../src/replica-catalog.js';
import { ErasurePlacementService } from '../../src/erasure-placement-service.js';

const [mode, catalogRoot, ...rest] = process.argv.slice(2);
const catalog = new ReplicaCatalog(catalogRoot, { lockDeadGraceMs: 50 });
await catalog.init();

if (mode === 'hold-lease') {
  const release = await catalog.acquireChunkLease(rest[0]);
  if (!release) { console.log('BUSY'); process.exit(2); }
  console.log('READY');
  setInterval(() => {}, 1000);
} else if (mode === 'repair') {
  const [storeRoot, peersFile, chunkId, countFile] = rest;
  const peers = JSON.parse(await readFile(peersFile, 'utf8'));
  const svc = new ErasurePlacementService({
    catalog,
    storeShard: async ({ nodeId, index, data }) => {
      // Slow stores widen the cross-process race the lease must close.
      await new Promise(r => setTimeout(r, 60));
      await appendFile(countFile, `${index}\n`);
      await mkdir(path.join(storeRoot, nodeId), { recursive: true });
      await writeFile(path.join(storeRoot, nodeId, String(index)), data);
    },
    fetchShard: async (nodeId, { index }) => {
      try { return await readFile(path.join(storeRoot, nodeId, String(index))); }
      catch { return null; }
    }
  });
  const result = await svc.repair({ chunkId, peers });
  console.log(JSON.stringify({ ok: result.ok, repaired: result.repaired, reason: result.reason ?? null }));
} else {
  console.error(`unknown mode ${mode}`);
  process.exit(2);
}
