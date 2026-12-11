#!/usr/bin/env node
/**
 * Loopback benchmark: sequential chunk fetch vs fetchChunksParallel (PR #75).
 *
 * Research script, not production code. It starts N in-process PeerTransport
 * servers on 127.0.0.1, each holding the same M content-addressed REAC1
 * envelopes in an OpaqueReplicaStore, then fetches all chunks three ways:
 *
 *   sequential-1-peer       fetchChunk one at a time from a single peer
 *   sequential-round-robin  fetchChunk one at a time, rotating peers
 *   parallel-c<k>           fetchChunksParallel with concurrencyPerPeer = k
 *
 * Every fetched chunk is re-hashed against its chunkId; a mismatch aborts
 * the run with a non-zero exit. Each mode runs `rounds` times after one
 * warm-up round; the reported time is the median.
 *
 * Honest-measurement caveats:
 * - Loopback only: no WAN latency, NAT, TLS or disk pressure beyond tmpfs-ish
 *   local storage. Numbers bound the per-frame signing/verification and
 *   segmentation cost, not real-network throughput.
 * - Rate limiters are injected with generous budgets. With production
 *   defaults the identity tier (16 burst / 5 per second unauthenticated,
 *   128 / 100 authenticated) would throttle frames long before fetch
 *   parallelism matters; this benchmark isolates the fetch path, it does
 *   not claim those rates are reachable under default admission policy.
 * - All peers share one process/CPU, so parallel modes compete with the
 *   servers for the same cores. A multi-host result can differ either way.
 *
 * Usage: node pesquisa/benchmarks/parallel-chunk-fetch-loopback.mjs
 *          [--peers 4] [--chunks 32] [--chunk-kib 256] [--rounds 5]
 */
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { createNodeIdentity, PeerRateLimiter } from '../../src/peer-security.js';
import { PeerTransport } from '../../src/peer-transport.js';
import { OpaqueReplicaStore, PeerStorageService } from '../../src/peer-storage-service.js';
import { fetchChunksParallel } from '../../src/parallel-chunk-fetcher.js';

function parseArgs(argv) {
  const opts = { peers: 4, chunks: 32, chunkKiB: 256, rounds: 5 };
  const flags = { '--peers': 'peers', '--chunks': 'chunks', '--chunk-kib': 'chunkKiB', '--rounds': 'rounds' };
  for (let i = 0; i < argv.length; i += 2) {
    const key = flags[argv[i]];
    const value = Number(argv[i + 1]);
    if (!key || !Number.isSafeInteger(value) || value < 1) {
      throw new Error(`Usage: [--peers N] [--chunks N] [--chunk-kib N] [--rounds N] (bad: ${argv[i]} ${argv[i + 1]})`);
    }
    opts[key] = value;
  }
  if (opts.peers > 16 || opts.chunks > 512 || opts.chunkKiB > 4096 || opts.rounds > 21) {
    throw new Error('Benchmark bounds: peers <= 16, chunks <= 512, chunk-kib <= 4096, rounds <= 21');
  }
  return opts;
}

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const median = values => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)];
// Generous budgets: see the caveat in the header. One limiter instance per
// transport so peers do not share a bucket the way production peers would not.
const generousLimiters = () => ({
  rateLimiter: new PeerRateLimiter({ capacity: 1_000_000, refillPerSecond: 1_000_000 }),
  unauthenticatedRateLimiter: new PeerRateLimiter({ capacity: 1_000_000, refillPerSecond: 1_000_000 }),
  socketRateLimiter: new PeerRateLimiter({ capacity: 1_000_000, refillPerSecond: 1_000_000 }),
  globalRateLimiter: new PeerRateLimiter({ capacity: 1_000_000, refillPerSecond: 1_000_000, maxPeers: 1 }),
});

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const chunkBytes = opts.chunkKiB * 1024;
  const maxChunkBytes = chunkBytes + 4096;
  const envelopes = Array.from({ length: opts.chunks }, () =>
    Buffer.concat([Buffer.from('REAC1'), randomBytes(28), randomBytes(chunkBytes)]));
  const chunkIds = envelopes.map(sha);
  const totalBytes = envelopes.reduce((sum, e) => sum + e.length, 0);

  const cleanups = [];
  try {
    const peerInfos = [];
    for (let p = 0; p < opts.peers; p++) {
      const root = await mkdtemp(path.join(tmpdir(), 'zion-bench-'));
      cleanups.push(() => rm(root, { recursive: true, force: true }));
      const identity = createNodeIdentity();
      const store = new OpaqueReplicaStore(root, {
        maxChunkBytes, maxStorageBytes: (opts.chunks + 1) * maxChunkBytes,
      });
      await store.init();
      for (const bytes of envelopes) await store.put(sha(bytes), bytes);
      const service = new PeerStorageService({
        identity, store, maxChunkBytes, partBytes: 96 * 1024,
        maxTransfers: 64, maxBufferedBytes: 64 * maxChunkBytes,
      });
      const server = new PeerTransport({
        identity, ...generousLimiters(),
        onMessage: (message, socket) => service.handle(message, socket, server),
      });
      const address = await server.listen();
      cleanups.push(() => server.close());
      peerInfos.push({ identity, address });
    }

    const clientIdentity = createNodeIdentity();
    const clientService = new PeerStorageService({
      identity: clientIdentity, store: {}, maxChunkBytes, partBytes: 96 * 1024,
      maxTransfers: 64, maxBufferedBytes: 64 * maxChunkBytes,
    });
    const transport = new PeerTransport({
      identity: clientIdentity, ...generousLimiters(),
      onMessage: async (message, socket) => {
        if (message.payload.type === 'CHUNK_DATA') await clientService.handle(message, socket, transport);
      },
    });
    cleanups.push(() => transport.close());
    const peers = [];
    for (const { identity, address } of peerInfos) {
      const socket = await transport.connect('127.0.0.1', address.port);
      cleanups.push(() => socket.destroy());
      peers.push({ nodeId: identity.nodeId, socket });
    }

    const verifyAll = got => {
      if (got.length !== chunkIds.length) throw new Error('Chunk count mismatch');
      got.forEach((bytes, i) => {
        if (!Buffer.isBuffer(bytes) || sha(bytes) !== chunkIds[i]) {
          throw new Error(`Chunk ${i} failed SHA-256 reverification`);
        }
      });
    };
    const sequential = async pickPeer => {
      const got = [];
      for (let i = 0; i < chunkIds.length; i++) {
        const peer = pickPeer(i);
        got.push(await clientService.fetchChunk(transport, peer.socket, peer.nodeId, chunkIds[i], { timeoutMs: 60_000 }));
      }
      return got;
    };
    const modes = [
      ['sequential-1-peer', () => sequential(() => peers[0])],
      ['sequential-round-robin', () => sequential(i => peers[i % peers.length])],
      ...[1, 2, 4].map(k => [`parallel-c${k}`, () => fetchChunksParallel({
        transport, storageService: clientService, peers, chunks: chunkIds,
        concurrencyPerPeer: k, timeoutMs: 60_000,
      })]),
    ];

    const results = [];
    for (const [name, run] of modes) {
      verifyAll(await run()); // warm-up, also proves the mode works at all
      const timesMs = [];
      for (let round = 0; round < opts.rounds; round++) {
        const started = performance.now();
        verifyAll(await run());
        timesMs.push(performance.now() - started);
      }
      const medianMs = median(timesMs);
      results.push({
        mode: name,
        medianMs: Math.round(medianMs * 10) / 10,
        minMs: Math.round(Math.min(...timesMs) * 10) / 10,
        maxMs: Math.round(Math.max(...timesMs) * 10) / 10,
        mibPerSecond: Math.round((totalBytes / (medianMs / 1000) / 1048576) * 10) / 10,
      });
    }
    const baseline = results[0].medianMs;
    for (const result of results) result.speedupVsSequential1Peer = Math.round((baseline / result.medianMs) * 100) / 100;

    console.log(JSON.stringify({
      benchmark: 'parallel-chunk-fetch-loopback',
      node: process.version, platform: `${process.platform}/${process.arch}`,
      peers: opts.peers, chunks: opts.chunks, chunkKiB: opts.chunkKiB,
      totalMiB: Math.round((totalBytes / 1048576) * 10) / 10, rounds: opts.rounds,
      rateLimiters: 'generous injected budgets (not production defaults)',
      results,
    }, null, 2));
  } finally {
    for (const cleanup of cleanups.reverse()) {
      try { await cleanup(); } catch { /* best-effort teardown */ }
    }
  }
}

main().catch(error => {
  console.error(`benchmark failed: ${error?.stack ?? error}`);
  process.exitCode = 1;
});
