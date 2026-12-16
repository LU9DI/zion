import test from 'node:test';
import assert from 'node:assert/strict';
import { createConnection } from 'node:net';
import { createNodeIdentity, signPeerFrame } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';

// Pre-registered criteria: docs/parser-fuzz-wire.md (F1-F4).
// Loopback, legacy transport, single host only.
let state = 0x51ab3;
const rnd = () => (state = (state * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
const randBytes = n => Buffer.from(Array.from({ length: n }, () => Math.floor(rnd() * 256)));
const waitFor = async (pred, label) => {
  const start = Date.now();
  while (Date.now() - start < 5_000) {
    if (pred()) return;
    await new Promise(r => setTimeout(r, 5));
  }
  throw new Error(`timeout: ${label}`);
};

test('wire parser fuzz: garbage never dispatches, honest frames still do',
  { timeout: 120_000 }, async t => {
    const serverId = createNodeIdentity();
    const clientId = createNodeIdentity();
    const dispatched = [];
    const transport = new PeerTransport({ identity: serverId, maxFrameBytes: 8192,
      onMessage: m => { dispatched.push(m.payload); } });
    const addr = await transport.listen();
    t.after(() => transport.close());

    const raw = () => new Promise((resolve, reject) => {
      const socket = createConnection({ host: '127.0.0.1', port: addr.port });
      socket.on('error', () => {});
      socket.once('connect', () => resolve(socket));
      socket.once('error', reject);
    });
    // Send bytes, resolve true if the server closes the socket.
    const sendAndAwaitClose = async bytes => {
      const socket = await raw();
      const closed = new Promise(r => socket.once('close', () => r(true)));
      socket.write(bytes);
      const result = await Promise.race([closed,
        new Promise(r => setTimeout(() => r(false), 2_000))]);
      socket.destroy();
      return result;
    };
    let pingSeq = 0;
    const honestPing = async () => {
      const { frame } = signPeerFrame(clientId,
        { type: 'PING', nonce: `ping-${pingSeq}` });
      const socket = await raw();
      socket.write(frame);
      await waitFor(() => dispatched.some(p => p.nonce === `ping-${pingSeq}`),
        `honest ping ${pingSeq}`);
      pingSeq++;
      socket.destroy();
    };

    await honestPing();

    // F1: seeded garbage batches; none dispatch, server closes socket.
    const honest = signPeerFrame(clientId, { type: 'PING', nonce: 'seed' }).frame;
    const batches = [
      () => Buffer.concat([randBytes(512), Buffer.from('\n')]),
      () => Buffer.concat([honest.subarray(0, 40 + Math.floor(rnd() * 200)),
        Buffer.from('\n')]),
      () => Buffer.from(JSON.stringify({ version: 1, nodeId: 'x'.repeat(64),
        timestamp: Date.now(), nonce: 'a'.repeat(32), payload: { type: 'PING' },
        publicKeyPem: 'junk', signature: 'AAAA' }) + '\n'),
      () => Buffer.from('{"a":1,"a":2}\n'),
      () => Buffer.from('['.repeat(500) + ']'.repeat(500) + '\n'),
      () => Buffer.from('\n'),
      () => Buffer.concat([Buffer.alloc(9000, 0x61), Buffer.from('\n')]),
      () => Buffer.from('null\n42\n"str"\n[]\n{}\n'),
    ];
    for (let round = 0; round < 4; round++) {
      for (const make of batches) {
        const before = dispatched.length;
        assert.equal(await sendAndAwaitClose(make()), true,
          'server must close socket on invalid frame');
        assert.equal(dispatched.length, before, 'garbage must not dispatch');
      }
      await honestPing(); // F2
    }

    // F3: single-byte flips anywhere in an honest frame never dispatch.
    for (let i = 0; i < 40; i++) {
      const mutated = Buffer.from(honest);
      const pos = Math.floor(rnd() * (mutated.length - 1));
      mutated[pos] ^= 1 << Math.floor(rnd() * 8);
      if (mutated.includes(0x0a, 0) && mutated.indexOf(0x0a) !== mutated.length - 1) continue;
      const before = dispatched.length;
      await sendAndAwaitClose(mutated);
      assert.equal(dispatched.length, before, `flip at ${pos} dispatched`);
    }
    await honestPing();

    // F4: pipelined invalid frames on one socket dispatch none.
    const before = dispatched.length;
    const pipelined = Buffer.concat(Array.from({ length: 50 },
      () => Buffer.concat([randBytes(64), Buffer.from('\n')])));
    await sendAndAwaitClose(pipelined);
    assert.equal(dispatched.length, before);
    await honestPing();

    // Only honest pings were ever dispatched, each exactly once.
    assert.equal(dispatched.length, pingSeq);
    assert.ok(dispatched.every(p => p.type === 'PING'));
  });
