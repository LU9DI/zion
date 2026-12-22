// Local tests for the Zion Railway handler. Run: node --test handler.test.mjs
// Zero dependencies; binds loopback ephemeral ports only; no deploy, no network egress.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { connect as netConnect } from 'node:net';
import { randomBytes } from 'node:crypto';
import {
  ReplayGuard, canonical, createEphemeralIdentity, parseConfig,
  signEnvelope, verifyEnvelope,
} from '../scripts/railway-handler/core.mjs';
import { OP, WsParser, encodeFrame, wsAcceptKey } from '../scripts/railway-handler/ws.mjs';
import { createHandler } from '../scripts/railway-handler/server.mjs';

const baseEnv = { HOST: '127.0.0.1', PORT: '0', ZION_TCP_PORT: '0' };

async function withHandler(env, opts, fn) {
  const config = parseConfig({ ...baseEnv, ...env });
  const handler = createHandler(config, opts);
  const ports = await handler.listen();
  try { return await fn({ handler, config, ...ports }); }
  finally { await handler.close(); }
}

function tcpExchange(port, writes, { waitLines = 1, timeoutMs = 3000 } = {}) {
  return new Promise((resolve, reject) => {
    const socket = netConnect(port, '127.0.0.1', async () => {
      for (const w of writes) {
        socket.write(w);
        await new Promise((r) => setTimeout(r, 10));
      }
    });
    let buffer = '';
    const lines = [];
    const timer = setTimeout(() => { socket.destroy(); reject(new Error(`timeout, got ${lines.length} lines`)); }, timeoutMs);
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      let idx;
      while ((idx = buffer.indexOf('\n')) !== -1) {
        lines.push(buffer.slice(0, idx));
        buffer = buffer.slice(idx + 1);
        if (lines.length >= waitLines) { clearTimeout(timer); socket.end(); resolve(lines); return; }
      }
    });
    socket.on('error', (err) => { clearTimeout(timer); reject(err); });
  });
}

test('canonical JSON sorts keys recursively and rejects non-finite/deep values', () => {
  assert.equal(canonical({ b: 1, a: { d: [2], c: 3 } }), '{"a":{"c":3,"d":[2]},"b":1}');
  assert.throws(() => canonical({ x: Infinity }), /non-finite/);
  let deep = {}; let cur = deep;
  for (let i = 0; i < 40; i++) { cur.n = {}; cur = cur.n; }
  assert.throws(() => canonical(deep), /too deep/);
});

test('signed envelope verifies; tamper, stale and identity mismatch reject', () => {
  const id = createEphemeralIdentity();
  const env = signEnvelope(id, { type: 'PING', nonce: 'a'.repeat(32) });
  assert.equal(verifyEnvelope(env).ok, true);
  const tampered = { ...env, payload: { type: 'PING', nonce: 'b'.repeat(32) } };
  assert.equal(verifyEnvelope(tampered).reason, 'bad-signature');
  assert.equal(verifyEnvelope(env, { now: Date.now() + 10 * 60_000 }).reason, 'stale-timestamp');
  const other = createEphemeralIdentity();
  assert.equal(verifyEnvelope({ ...env, publicKeyPem: other.publicKeyPem }).reason, 'identity-mismatch');
  assert.equal(verifyEnvelope({ ...env, payload: { type: 'NOPE' } }).reason, 'unsupported-operation');
  assert.equal(verifyEnvelope(signEnvelope(id, { type: 'PING', nonce: 'x', extra: 1 })).reason, 'invalid-ping-nonce');
});

test('replay guard rejects the same nodeId+nonce twice and fails closed when full', () => {
  const guard = new ReplayGuard({ maxEntries: 2 });
  const id = createEphemeralIdentity();
  const a = signEnvelope(id, { type: 'PING', nonce: 'a'.repeat(32) });
  assert.equal(guard.accept(a), true);
  assert.equal(guard.accept(a), false);
  assert.equal(guard.accept(signEnvelope(id, { type: 'PING', nonce: 'b'.repeat(32) })), true);
  assert.equal(guard.accept(signEnvelope(id, { type: 'PING', nonce: 'c'.repeat(32) })), false);
});

test('config fails closed: non-loopback without allowlist, official without custody inputs', () => {
  assert.throws(() => parseConfig({ HOST: '0.0.0.0', PORT: '8080' }), /allowlist/);
  assert.equal(parseConfig({ HOST: '0.0.0.0', PORT: '8080', ZION_SMOKE_ONLY: '1' }).smokeOnly, true);
  assert.throws(() => parseConfig({ ...baseEnv, ZION_HANDLER_MODE: 'official' }), /official mode requires/);
  assert.throws(() => parseConfig({ ...baseEnv, ZION_TRUSTED_PEER_IDS: 'not-hex' }), /hex64/);
});

test('genesis pin mismatch refuses handler creation; matching pin reports pinned', async () => {
  const { writeFileSync, mkdtempSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { createHash } = await import('node:crypto');
  const dir = mkdtempSync(join(tmpdir(), 'zion-handler-'));
  const file = join(dir, 'genesis.json');
  writeFileSync(file, '{"placeholder":true}');
  const digest = createHash('sha256').update('{"placeholder":true}').digest('hex');
  assert.throws(
    () => createHandler(parseConfig({ ...baseEnv, ZION_GENESIS_FILE: file, ZION_GENESIS_SHA256: '0'.repeat(64) })),
    /pin mismatch/,
  );
  const handler = createHandler(parseConfig({ ...baseEnv, ZION_GENESIS_FILE: file, ZION_GENESIS_SHA256: digest }));
  assert.equal(handler.health().genesis, 'pinned');
  await handler.close();
});

test('HTTP /health reports alive, canary 0/72h and scale-to-zero soak rule', async () => {
  await withHandler({}, { identity: createEphemeralIdentity() }, async ({ httpPort }) => {
    const res = await fetch(`http://127.0.0.1:${httpPort}/health`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, 'alive');
    assert.equal(body.canary, '0/72h');
    assert.match(body.scaleToZero, /must-be-off-for-soak/);
    assert.equal(body.identity, 'ephemeral-smoke');
    assert.match(body.nodeId, /^[a-f0-9]{64}$/);
    assert.equal((await fetch(`http://127.0.0.1:${httpPort}/nope`)).status, 404);
  });
});

test('TCP newline framing: split + coalesced frames, signed PONG verifies', async () => {
  const serverId = createEphemeralIdentity();
  const clientId = createEphemeralIdentity();
  await withHandler({ ZION_TCP_PORT: '0' }, { identity: serverId }, async ({ config, handler }) => {
    // tcpPort 0 in config means disabled; use a second handler with a real ephemeral TCP port via env override below.
    assert.equal(config.tcpPort, 0);
    assert.equal(handler.health().transports.tcpPort, null);
  });
  // Real TCP: pick port by binding 0 through a raw config object.
  const config = { ...parseConfig(baseEnv), tcpPort: 0 };
  config.tcpPort = await freePort();
  const handler = createHandler(config, { identity: serverId });
  const { tcpPort } = await handler.listen();
  try {
    const nonce1 = 'a'.repeat(32); const nonce2 = 'b'.repeat(32);
    const frame1 = `${JSON.stringify(signEnvelope(clientId, { type: 'PING', nonce: nonce1 }))}\n`;
    const frame2 = `${JSON.stringify(signEnvelope(clientId, { type: 'PING', nonce: nonce2 }))}\n`;
    const half = Math.floor(frame1.length / 2);
    const lines = await tcpExchange(tcpPort, [frame1.slice(0, half), frame1.slice(half) + frame2], { waitLines: 2 });
    const pongs = lines.map((l) => verifyEnvelope(JSON.parse(l)));
    assert.deepEqual(pongs.map((p) => p.ok), [true, true]);
    assert.deepEqual(pongs.map((p) => p.payload), [
      { type: 'PONG', nonce: nonce1 }, { type: 'PONG', nonce: nonce2 },
    ]);
    assert.equal(pongs[0].nodeId, serverId.nodeId);
  } finally { await handler.close(); }
});

async function freePort() {
  const { createServer } = await import('node:net');
  const srv = createServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { port } = srv.address();
  await new Promise((r) => srv.close(r));
  return port;
}

test('TCP oversize frame without newline closes the connection', async () => {
  const config = { ...parseConfig(baseEnv), tcpPort: await freePort() };
  const handler = createHandler(config, { identity: createEphemeralIdentity() });
  const { tcpPort } = await handler.listen();
  try {
    await new Promise((resolve, reject) => {
      const socket = netConnect(tcpPort, '127.0.0.1', () => socket.write(Buffer.alloc(300 * 1024, 0x61)));
      const timer = setTimeout(() => reject(new Error('connection not closed')), 3000);
      socket.on('close', () => { clearTimeout(timer); resolve(); });
      socket.on('error', () => {});
    });
  } finally { await handler.close(); }
});

test('smoke mode refuses non-PING operations; allowlist refuses unknown peers; replay refused', async () => {
  const serverId = createEphemeralIdentity();
  const clientId = createEphemeralIdentity();
  const config = { ...parseConfig({ ...baseEnv, ZION_TRUSTED_PEER_IDS: clientId.nodeId }), tcpPort: await freePort() };
  const handler = createHandler(config, { identity: serverId });
  const { tcpPort } = await handler.listen();
  try {
    const store = signEnvelope(clientId, {
      type: 'GET_CHUNK', requestId: 'a'.repeat(32), chunkId: 'b'.repeat(64),
    });
    const [line1] = await tcpExchange(tcpPort, [`${JSON.stringify(store)}\n`]);
    assert.equal(JSON.parse(line1).code, 'smoke-only-ping');

    const stranger = createEphemeralIdentity();
    const ping = signEnvelope(stranger, { type: 'PING', nonce: 'c'.repeat(32) });
    const [line2] = await tcpExchange(tcpPort, [`${JSON.stringify(ping)}\n`]);
    assert.equal(JSON.parse(line2).code, 'peer-not-allowlisted');

    const goodPing = signEnvelope(clientId, { type: 'PING', nonce: 'd'.repeat(32) });
    const text = `${JSON.stringify(goodPing)}\n`;
    const lines = await tcpExchange(tcpPort, [text, text], { waitLines: 2 });
    assert.equal(verifyEnvelope(JSON.parse(lines[0])).payload.type, 'PONG');
    assert.equal(JSON.parse(lines[1]).code, 'replay');
  } finally { await handler.close(); }
});

test('official mode dispatches to injected handler and signs the reply', async () => {
  const serverId = createEphemeralIdentity();
  const clientId = createEphemeralIdentity();
  const config = {
    ...parseConfig({ ...baseEnv, ZION_TRUSTED_PEER_IDS: clientId.nodeId }),
    mode: 'official', smokeOnly: false, tcpPort: await freePort(),
  };
  const seen = [];
  const handler = createHandler(config, {
    identity: serverId,
    onMessage: async (payload, ctx) => {
      seen.push({ payload, ctx });
      return { type: 'STORE_REJECTED', chunkId: payload.chunkId, code: 'CAPACITY_EXHAUSTED', availableBytes: 0 };
    },
  });
  const { tcpPort } = await handler.listen();
  try {
    const req = signEnvelope(clientId, {
      type: 'GET_CHUNK', requestId: 'a'.repeat(32), chunkId: 'b'.repeat(64),
    });
    const [line] = await tcpExchange(tcpPort, [`${JSON.stringify(req)}\n`]);
    const reply = verifyEnvelope(JSON.parse(line));
    assert.equal(reply.ok, true);
    assert.equal(reply.payload.type, 'STORE_REJECTED');
    assert.equal(seen[0].ctx.peerNodeId, clientId.nodeId);
    assert.equal(seen[0].ctx.transport, 'tcp');
  } finally { await handler.close(); }
});

test('WebSocket: handshake, masked PING -> signed PONG, ping->pong, fragmentation', async () => {
  const serverId = createEphemeralIdentity();
  const clientId = createEphemeralIdentity();
  await withHandler({}, { identity: serverId }, async ({ httpPort }) => {
    const key = randomBytes(16).toString('base64');
    const socket = netConnect(httpPort, '127.0.0.1');
    const parser = new WsParser({ expectMasked: false });
    const events = [];
    let handshaken = false;
    let buffer = Buffer.alloc(0);
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('ws timeout')), 3000);
      socket.on('connect', () => socket.write(
        'GET /zion/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
        + `Sec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`,
      ));
      socket.on('data', (chunk) => {
        if (!handshaken) {
          buffer = Buffer.concat([buffer, chunk]);
          const end = buffer.indexOf('\r\n\r\n');
          if (end === -1) return;
          const headers = buffer.subarray(0, end).toString('utf8');
          assert.match(headers, /^HTTP\/1\.1 101/);
          assert.ok(headers.includes(wsAcceptKey(key)));
          handshaken = true;
          const nonce = 'e'.repeat(32);
          const text = JSON.stringify(signEnvelope(clientId, { type: 'PING', nonce }));
          const half = Math.floor(text.length / 2);
          socket.write(encodeFrame(text.slice(0, half), { mask: true, fin: false }));
          socket.write(encodeFrame(text.slice(half), { mask: true, opcode: OP.CONT }));
          socket.write(encodeFrame('hi', { mask: true, opcode: OP.PING }));
          chunk = buffer.subarray(end + 4);
          if (!chunk.length) return;
        }
        events.push(...parser.push(chunk));
        if (events.some((e) => e.kind === 'message') && events.some((e) => e.kind === 'pong')) {
          clearTimeout(timer); resolve();
        }
      });
      socket.on('error', reject);
    });
    const message = events.find((e) => e.kind === 'message');
    const pong = verifyEnvelope(JSON.parse(message.data.toString('utf8')));
    assert.equal(pong.ok, true);
    assert.deepEqual(pong.payload, { type: 'PONG', nonce: 'e'.repeat(32) });
    assert.equal(events.find((e) => e.kind === 'pong').data.toString(), 'hi');
    socket.destroy();
  });
});

test('WebSocket: unmasked client frame is rejected (connection closed)', async () => {
  await withHandler({}, { identity: createEphemeralIdentity() }, async ({ httpPort }) => {
    const key = randomBytes(16).toString('base64');
    await new Promise((resolve, reject) => {
      const socket = netConnect(httpPort, '127.0.0.1', () => socket.write(
        'GET /zion/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
        + `Sec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`,
      ));
      const timer = setTimeout(() => reject(new Error('not closed')), 3000);
      let sent = false;
      socket.on('data', () => {
        if (!sent) { sent = true; socket.write(encodeFrame('{}', { mask: false })); }
      });
      socket.on('close', () => { clearTimeout(timer); resolve(); });
      socket.on('error', () => {});
    });
  });
});

test('rate limit: burst beyond bucket gets rate-limited errors, connection stays usable', async () => {
  const config = { ...parseConfig(baseEnv), tcpPort: await freePort() };
  const handler = createHandler(config, { identity: createEphemeralIdentity() });
  const { tcpPort } = await handler.listen();
  try {
    const clientId = createEphemeralIdentity();
    const frames = Array.from({ length: 40 }, (_, i) => `${JSON.stringify(
      signEnvelope(clientId, { type: 'PING', nonce: i.toString(16).padStart(32, '0') }),
    )}\n`).join('');
    const lines = await tcpExchange(tcpPort, [frames], { waitLines: 40 });
    const codes = lines.map((l) => { const j = JSON.parse(l); return j.type === 'ERROR' ? j.code : 'PONG'; });
    assert.ok(codes.filter((c) => c === 'PONG').length >= 30, codes.join(','));
    assert.ok(codes.includes('rate-limited'), codes.join(','));
  } finally { await handler.close(); }
});
