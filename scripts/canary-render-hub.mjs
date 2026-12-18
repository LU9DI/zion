#!/usr/bin/env node
// Zion zero-cost canary hub for Render free web service in the EXISTING
// workspace (no new account, no card). Nodes 1 (PC) and 2 (phone 4G/5G
// behind CGNAT) dial OUTBOUND WSS to this hub; the hub relays fragments
// between authenticated clients and returns peer acks. Hub-and-spoke is a
// declared restriction, never direct P2P mesh proof.
// No dependencies. Requires ZION_CANARY_TOKEN (>=32 chars, out-of-band).
// Hard traffic cap: closes everything before CANARY_TRAFFIC_CAP_BYTES
// (default 500 MB, far below Render free 5 GB) so cost stays exactly R$0
// even if the workspace happens to have a card on file.
import http from 'node:http';
import crypto from 'node:crypto';

const token = process.env.ZION_CANARY_TOKEN ?? '';
if (token.length < 32) { console.error('ZION_CANARY_TOKEN >=32 chars required'); process.exit(2); }
const port = Number(process.env.PORT ?? 10000);
const capBytes = Math.min(Number(process.env.CANARY_TRAFFIC_CAP_BYTES ?? 500_000_000), 500_000_000);
const MAX_FRAME = 65536;
let trafficBytes = 0;
const clients = new Map(); // id -> {sock, role, session, lastSeq}
const sign = (body) => crypto.createHmac('sha256', token).update(body).digest('hex');
const log = (event, extra = {}) => console.log(JSON.stringify({ ts: new Date().toISOString(), event, trafficBytes, capBytes, ...extra }));

function account(n) {
  trafficBytes += n;
  if (trafficBytes > capBytes) {
    log('traffic-cap-exceeded-aborting', {});
    for (const c of clients.values()) c.sock.destroy();
    process.exit(3);
  }
}
function sendFrame(sock, text) {
  const payload = Buffer.from(text);
  account(payload.length + 10);
  const len = payload.length;
  const head = len < 126 ? Buffer.from([0x81, len])
    : Buffer.from([0x81, 126, len >> 8, len & 0xff]);
  sock.write(Buffer.concat([head, payload]));
}
function sendMsg(client, obj) {
  sendFrame(client.sock, JSON.stringify({ ...obj, mac: sign(JSON.stringify(obj)) }));
}

const server = http.createServer((req, res) => {
  account(200);
  if (req.url === '/healthz') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, clients: clients.size, trafficBytes, capBytes, costBrl: 0 }));
  } else { res.writeHead(404); res.end(); }
});

server.on('upgrade', (req, sock) => {
  const key = req.headers['sec-websocket-key'];
  if (!key || req.url !== '/canary') { sock.destroy(); return; }
  const accept = crypto.createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
    + `Connection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
  const id = crypto.randomUUID();
  const client = { sock, role: null, session: null, lastSeq: -1 };
  clients.set(id, client);
  let buf = Buffer.alloc(0);
  sock.on('data', (chunk) => {
    account(chunk.length);
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      if (buf.length < 2) return;
      const op = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f; let off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { sock.destroy(); return; }
      if (len > MAX_FRAME) { sock.destroy(); return; }
      const maskOff = off; if (masked) off += 4;
      if (buf.length < off + len) return;
      let payload = buf.subarray(off, off + len);
      if (masked) {
        const mask = buf.subarray(maskOff, maskOff + 4);
        payload = Buffer.from(payload.map((b, i) => b ^ mask[i % 4]));
      }
      buf = buf.subarray(off + len);
      if (op === 8) { sock.end(); return; }
      if (op === 9) { sock.write(Buffer.from([0x8a, 0])); continue; }
      if (op !== 1) continue;
      let msg; try { msg = JSON.parse(payload.toString()); } catch { sock.destroy(); return; }
      const { mac, ...rest } = msg;
      const expect = sign(JSON.stringify(rest));
      if (!mac || mac.length !== expect.length
        || !crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(expect))) {
        log('unauthenticated-refused', {});
        sock.destroy(); return;
      }
      if (msg.type === 'hello') {
        client.role = String(msg.role ?? ''); client.session = String(msg.session ?? '');
        log('hello', { role: client.role, clients: clients.size });
        sendMsg(client, { type: 'welcome', peers: [...clients.values()].filter((c) => c.role).length - 1 });
        continue;
      }
      if (!client.role) { sock.destroy(); return; }
      if (msg.type === 'fragment') {
        if (!(msg.seq > client.lastSeq)) { log('replay-refused', { role: client.role, seq: msg.seq }); continue; }
        client.lastSeq = msg.seq;
        const body = Buffer.from(msg.payloadB64 ?? '', 'base64');
        const sha = crypto.createHash('sha256').update(body).digest('hex');
        if (sha !== msg.sha256) { sendMsg(client, { type: 'peer-ack', seq: msg.seq, ok: false, sha256: sha }); continue; }
        let relayed = 0;
        for (const [oid, other] of clients) {
          if (oid !== id && other.role) {
            sendMsg(other, { type: 'relayed-fragment', from: client.role, seq: msg.seq, payloadB64: msg.payloadB64, sha256: msg.sha256, replyTo: id });
            relayed += 1;
          }
        }
        if (relayed === 0) sendMsg(client, { type: 'no-peer', seq: msg.seq });
      } else if (msg.type === 'peer-ack') {
        const target = clients.get(msg.replyTo);
        if (target) sendMsg(target, { type: 'peer-ack', seq: msg.seq, ok: msg.ok === true, sha256: msg.sha256, from: client.role });
      }
    }
  });
  const drop = () => { if (clients.delete(id)) log('drop', { role: client.role, clients: clients.size }); };
  sock.on('close', drop); sock.on('error', drop);
});

server.listen(port, () => log('hub-listening', { port, note: 'existing Render workspace only; no new account; cost R$0' }));
