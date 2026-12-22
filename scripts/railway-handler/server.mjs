// Zion Railway handler — HTTP /health + WebSocket (WSS at Railway edge)
// + raw TCP (Railway TCP Proxy target). No deploy is performed by this
// file; it only listens when executed / when listen() is called.
//
// Transport honesty:
//  - Railway HTTPS/WSS terminates TLS at Railway's edge. That is NOT the
//    mutual TLS the Zion node transport requires for remote peers, and no
//    client certificate reaches this process. WSS here therefore relies
//    on the signed-envelope verification + trustedPeerIds allowlist and
//    is suitable for smoke/relay experiments only, pending GPT review.
//  - Railway TCP Proxy forwards raw TCP, so a future integration can
//    terminate Zion mutual TLS inside the container on ZION_TCP_PORT.
//    This minimal handler speaks the newline-framed signed-envelope
//    protocol on that port; wiring it to PeerTransport/PeerStorageService
//    (with CA/genesis custody) is a separate, approved step.
//  - Canary stays 0/72h. Scale-to-zero may stay ON for smoke; it MUST be
//    turned OFF before any soak (hibernation kills persistent connections
//    and invalidates a 72h window).
import { createServer as createHttpServer } from 'node:http';
import { createServer as createTcpServer } from 'node:net';
import {
  MAX_FRAME_BYTES, ReplayGuard, TokenBucket, checkGenesisPin,
  createEphemeralIdentity, loadIdentityFile, parseConfig, signEnvelope, verifyEnvelope,
} from './core.mjs';
import { OP, WsParser, encodeFrame, wsAcceptKey } from './ws.mjs';

export function createHandler(config, { onMessage = null, identity = null, now = () => Date.now() } = {}) {
  const genesis = checkGenesisPin(config);
  const replay = new ReplayGuard();
  const startedAt = now();
  let connections = 0;
  const sockets = new Set();

  const identityKind = identity ? (config.identityFile ? 'file' : 'ephemeral-smoke') : 'none';

  function health() {
    return {
      status: 'alive',
      service: 'zion-railway-handler',
      canary: '0/72h',
      mode: config.mode,
      smokeOnly: config.smokeOnly,
      transports: { http: true, ws: '/zion/ws', tcpPort: config.tcpPort || null },
      identity: identityKind,
      nodeId: identity?.nodeId ?? null,
      genesis,
      allowlistSize: config.trustedPeerIds.size,
      scaleToZero: 'on-ok-for-smoke; must-be-off-for-soak',
      connections,
      uptimeSec: Math.floor((now() - startedAt) / 1000),
    };
  }

  // Returns a reply object (signed envelope or transport-control error) or null.
  async function dispatch(rawText, ctx) {
    let message;
    try { message = JSON.parse(rawText); } catch { return { type: 'ERROR', code: 'malformed-json' }; }
    const verified = verifyEnvelope(message, { now: now() });
    if (!verified.ok) return { type: 'ERROR', code: verified.reason };
    if (config.trustedPeerIds.size > 0 && !config.trustedPeerIds.has(verified.nodeId)) {
      return { type: 'ERROR', code: 'peer-not-allowlisted' };
    }
    if (!replay.accept(message, now())) return { type: 'ERROR', code: 'replay' };
    const { payload } = verified;
    if (payload.type === 'PING') {
      if (!identity) return { type: 'ERROR', code: 'no-identity-configured' };
      return signEnvelope(identity, { type: 'PONG', nonce: payload.nonce }, { now: now() });
    }
    if (config.smokeOnly || config.mode === 'smoke') {
      return { type: 'ERROR', code: 'smoke-only-ping' };
    }
    if (!onMessage) return { type: 'ERROR', code: 'handler-not-wired' };
    const replyPayload = await onMessage(payload, { peerNodeId: verified.nodeId, transport: ctx.transport });
    if (!replyPayload) return null;
    if (!identity) return { type: 'ERROR', code: 'no-identity-configured' };
    return signEnvelope(identity, replyPayload, { now: now() });
  }

  // Per-connection sequential queue with a hard cap (mirrors the node
  // transport's bounded-queue rule: overflow closes the connection).
  function makeSession(send, close, transport) {
    const bucket = new TokenBucket({ now });
    let queue = Promise.resolve();
    let queued = 0;
    let closed = false;
    return {
      enqueue(rawText) {
        if (closed) return;
        if (!bucket.allow()) { send(JSON.stringify({ type: 'ERROR', code: 'rate-limited' })); return; }
        if (queued >= config.maxQueuedPerConnection) { closed = true; close(); return; }
        queued += 1;
        queue = queue.then(async () => {
          try {
            const reply = await dispatch(rawText, { transport });
            if (reply && !closed) send(JSON.stringify(reply));
          } catch {
            if (!closed) send(JSON.stringify({ type: 'ERROR', code: 'handler-error' }));
          } finally { queued -= 1; }
        });
      },
      get closed() { return closed; },
      markClosed() { closed = true; },
    };
  }

  function track(socket) {
    if (connections >= config.maxConnections) { socket.destroy(); return false; }
    connections += 1;
    sockets.add(socket);
    socket.setTimeout(config.idleTimeoutMs, () => socket.destroy());
    socket.on('close', () => { connections -= 1; sockets.delete(socket); });
    socket.on('error', () => socket.destroy());
    return true;
  }

  const httpServer = createHttpServer((req, res) => {
    if (req.method === 'GET' && (req.url === '/health' || req.url === '/readyz')) {
      const body = JSON.stringify(health());
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(body);
      return;
    }
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'not-found' }));
  });

  httpServer.on('upgrade', (req, socket, head) => {
    const reject = (code) => { socket.write(`HTTP/1.1 ${code}\r\nConnection: close\r\n\r\n`); socket.destroy(); };
    if (req.url !== '/zion/ws') return reject('404 Not Found');
    const key = req.headers['sec-websocket-key'];
    if (req.headers.upgrade?.toLowerCase() !== 'websocket' || !key
      || req.headers['sec-websocket-version'] !== '13') return reject('400 Bad Request');
    if (!track(socket)) return;
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n'
      + 'Upgrade: websocket\r\nConnection: Upgrade\r\n'
      + `Sec-WebSocket-Accept: ${wsAcceptKey(key)}\r\n\r\n`,
    );
    const parser = new WsParser({ expectMasked: true });
    const session = makeSession(
      (text) => { if (!socket.destroyed) socket.write(encodeFrame(text)); },
      () => socket.destroy(),
      'ws',
    );
    const pingTimer = setInterval(() => {
      if (!socket.destroyed) socket.write(encodeFrame('hb', { opcode: OP.PING }));
    }, 25_000);
    pingTimer.unref();
    socket.on('close', () => { clearInterval(pingTimer); session.markClosed(); });
    const feed = (chunk) => {
      let events;
      try { events = parser.push(chunk); } catch { socket.destroy(); return; }
      for (const ev of events) {
        socket.setTimeout(config.idleTimeoutMs, () => socket.destroy());
        if (ev.kind === 'message') session.enqueue(ev.data.toString('utf8').replace(/\n$/, ''));
        else if (ev.kind === 'ping') socket.write(encodeFrame(ev.data, { opcode: OP.PONG }));
        else if (ev.kind === 'close') {
          socket.write(encodeFrame(Buffer.alloc(0), { opcode: OP.CLOSE }));
          socket.end();
        }
      }
    };
    if (head?.length) feed(head);
    socket.on('data', feed);
  });

  const tcpServer = config.tcpPort ? createTcpServer((socket) => {
    if (!track(socket)) return;
    socket.setKeepAlive(true, 25_000);
    const session = makeSession(
      (text) => { if (!socket.destroyed) socket.write(`${text}\n`); },
      () => socket.destroy(),
      'tcp',
    );
    socket.on('close', () => session.markClosed());
    let buffer = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      socket.setTimeout(config.idleTimeoutMs, () => socket.destroy());
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > MAX_FRAME_BYTES && !buffer.includes(0x0a)) { socket.destroy(); return; }
      let idx;
      while ((idx = buffer.indexOf(0x0a)) !== -1) {
        const line = buffer.subarray(0, idx);
        buffer = buffer.subarray(idx + 1);
        if (line.length > MAX_FRAME_BYTES) { socket.destroy(); return; }
        if (line.length === 0) continue; // keepalive empty line
        session.enqueue(line.toString('utf8'));
      }
      if (buffer.length > MAX_FRAME_BYTES) socket.destroy();
    });
  }) : null;

  return {
    health,
    async listen() {
      await new Promise((resolve, reject) => {
        httpServer.once('error', reject);
        httpServer.listen(config.port, config.host, resolve);
      });
      if (tcpServer) {
        await new Promise((resolve, reject) => {
          tcpServer.once('error', reject);
          tcpServer.listen(config.tcpPort, config.host, resolve);
        });
      }
      return { httpPort: httpServer.address().port, tcpPort: tcpServer?.address().port ?? null };
    },
    async close() {
      for (const socket of sockets) socket.destroy();
      await Promise.all([
        new Promise((r) => httpServer.close(r)),
        tcpServer ? new Promise((r) => tcpServer.close(r)) : Promise.resolve(),
      ]);
    },
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const config = parseConfig(process.env);
  const identity = config.identityFile
    ? loadIdentityFile(config.identityFile)
    : config.ephemeralIdentity ? createEphemeralIdentity() : null;
  const handler = createHandler(config, { identity });
  const { httpPort, tcpPort } = await handler.listen();
  // NodeId is public; key/genesis contents are never printed.
  console.log(JSON.stringify({
    event: 'listening', host: config.host, httpPort, tcpPort,
    mode: config.mode, smokeOnly: config.smokeOnly,
    nodeId: identity?.nodeId ?? null, canary: '0/72h',
  }));
  const shutdown = async () => { await handler.close(); process.exit(0); };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}
