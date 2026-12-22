// Smoke client: sends one signed Zion PING (ephemeral identity) over
// ws://, wss:// or tcp:// and verifies the signed PONG. Exit 0 = PASS.
// Usage: node smoke-client.mjs ws://127.0.0.1:8080/zion/ws
//        node smoke-client.mjs wss://<railway-domain>/zion/ws
//        node smoke-client.mjs tcp://<proxy-host>:<proxy-port>
// This proves the handler speaks the envelope protocol; it does NOT
// prove a canary node, storage, or mutual TLS. Canary stays 0/72h.
import { connect as netConnect } from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import { randomBytes } from 'node:crypto';
import { createEphemeralIdentity, signEnvelope, verifyEnvelope } from './core.mjs';
import { OP, WsParser, encodeFrame, wsAcceptKey } from './ws.mjs';

const target = process.argv[2];
if (!target) { console.error('usage: node smoke-client.mjs <ws://|wss://|tcp://...>'); process.exit(2); }
const url = new URL(target);
const identity = createEphemeralIdentity();
const nonce = randomBytes(16).toString('hex');
const ping = signEnvelope(identity, { type: 'PING', nonce });
const pingText = JSON.stringify(ping);

const timeout = setTimeout(() => { console.error('FAIL timeout'); process.exit(1); }, 10_000);

function checkReply(text) {
  clearTimeout(timeout);
  let reply;
  try { reply = JSON.parse(text); } catch { console.error('FAIL non-JSON reply'); process.exit(1); }
  if (reply.type === 'ERROR') { console.error(`FAIL handler error: ${reply.code}`); process.exit(1); }
  const verified = verifyEnvelope(reply);
  if (!verified.ok) { console.error(`FAIL PONG verification: ${verified.reason}`); process.exit(1); }
  if (verified.payload.type !== 'PONG' || verified.payload.nonce !== nonce) {
    console.error('FAIL PONG nonce mismatch'); process.exit(1);
  }
  console.log(JSON.stringify({
    result: 'PASS', transport: url.protocol.replace(':', ''),
    peerNodeId: verified.nodeId, canary: '0/72h',
    note: 'envelope smoke only; not a canary node',
  }));
  process.exit(0);
}

if (url.protocol === 'tcp:') {
  const socket = netConnect(Number(url.port), url.hostname, () => socket.write(`${pingText}\n`));
  let buffer = '';
  socket.on('data', (chunk) => {
    buffer += chunk.toString('utf8');
    const idx = buffer.indexOf('\n');
    if (idx !== -1) { socket.end(); checkReply(buffer.slice(0, idx)); }
  });
  socket.on('error', (err) => { console.error(`FAIL ${err.message}`); process.exit(1); });
} else if (url.protocol === 'ws:' || url.protocol === 'wss:') {
  const secure = url.protocol === 'wss:';
  const port = Number(url.port || (secure ? 443 : 80));
  const key = randomBytes(16).toString('base64');
  const socket = secure
    ? tlsConnect(port, url.hostname, { servername: url.hostname })
    : netConnect(port, url.hostname);
  const parser = new WsParser({ expectMasked: false });
  let handshaken = false;
  let buffer = Buffer.alloc(0);
  socket.on(secure ? 'secureConnect' : 'connect', () => {
    socket.write(
      `GET ${url.pathname || '/zion/ws'} HTTP/1.1\r\nHost: ${url.host}\r\n`
      + 'Upgrade: websocket\r\nConnection: Upgrade\r\n'
      + `Sec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`,
    );
  });
  socket.on('data', (chunk) => {
    if (!handshaken) {
      buffer = Buffer.concat([buffer, chunk]);
      const end = buffer.indexOf('\r\n\r\n');
      if (end === -1) return;
      const headers = buffer.subarray(0, end).toString('utf8');
      if (!headers.startsWith('HTTP/1.1 101') || !headers.includes(wsAcceptKey(key))) {
        console.error('FAIL websocket handshake'); process.exit(1);
      }
      handshaken = true;
      socket.write(encodeFrame(pingText, { mask: true }));
      chunk = buffer.subarray(end + 4);
      if (!chunk.length) return;
    }
    let events;
    try { events = parser.push(chunk); } catch { console.error('FAIL ws framing'); process.exit(1); }
    for (const ev of events) {
      if (ev.kind === 'ping') socket.write(encodeFrame(ev.data, { opcode: OP.PONG, mask: true }));
      else if (ev.kind === 'message') { socket.end(); checkReply(ev.data.toString('utf8')); }
      else if (ev.kind === 'close') { console.error('FAIL closed by peer'); process.exit(1); }
    }
  });
  socket.on('error', (err) => { console.error(`FAIL ${err.message}`); process.exit(1); });
} else {
  console.error(`unsupported protocol ${url.protocol}`);
  process.exit(2);
}
