#!/usr/bin/env node
// One Zion probe node inside a network namespace.
//   serve <port>            fragment store, hash-verified, fail-closed
//   send <ip> <port> <n> <tag>  send n fragments with retries, print JSON
//   verify <ip> <port> <n> <tag> ask peer which fragments it holds
import { createServer, connect } from 'node:net';
import { createHash } from 'node:crypto';

const sha = (s) => createHash('sha256').update(s).digest('hex');
const payload = (tag, i) => `zion-fragment:${tag}:${i}:${'x'.repeat(512)}`;
const [mode, ...a] = process.argv.slice(2);

function rpc(ip, port, msg, timeoutMs = 3000) {
  return new Promise((resolve) => {
    const s = connect(Number(port), ip); let buf = '', done = false;
    const fin = (v) => { if (!done) { done = true; s.destroy(); resolve(v); } };
    s.setTimeout(timeoutMs, () => fin({ ok: false, error: 'timeout' }));
    s.on('error', (e) => fin({ ok: false, error: e.code ?? 'error' }));
    s.setEncoding('utf8');
    s.on('connect', () => s.write(`${JSON.stringify(msg)}\n`));
    s.on('data', (c) => { buf += c; const i = buf.indexOf('\n');
      if (i >= 0) { try { fin(JSON.parse(buf.slice(0, i))); }
        catch { fin({ ok: false, error: 'bad-reply' }); } } });
  });
}

if (mode === 'serve') {
  const store = new Map(); let corruptedBytes = 0;
  createServer((s) => { let buf = ''; s.setEncoding('utf8');
    s.on('error', () => {});
    s.on('data', (c) => { buf += c; let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        let m = null; try { m = JSON.parse(line); } catch {}
        const reply = (v) => s.write(`${JSON.stringify(v)}\n`);
        if (m?.op === 'put' && typeof m.payload === 'string') {
          if (sha(m.payload) !== m.hash) {
            corruptedBytes += Buffer.byteLength(m.payload);
            reply({ ok: false, reason: 'hash-mismatch' }); continue;
          }
          store.set(m.id, m.hash); reply({ ok: true });
        } else if (m?.op === 'have') {
          const held = m.ids.filter((id) => store.has(id) &&
            store.get(id) === sha(payload(m.tag, Number(id.split(':').pop()))));
          reply({ ok: true, held, corruptedBytes });
        } else if (m?.op === 'ping') reply({ ok: true });
        else reply({ ok: false, reason: 'bad-op' });
      } });
  }).listen(Number(a[0]), '0.0.0.0', () => console.log('ready'));
} else if (mode === 'send' || mode === 'verify') {
  const [ip, port, n, tag] = a; const total = Number(n);
  const ids = Array.from({ length: total }, (_, i) => `${tag}:${i}`);
  if (mode === 'verify') {
    const r = await rpc(ip, port, { op: 'have', ids, tag }, 5000);
    console.log(JSON.stringify({ held: r.held?.length ?? 0, total,
      corruptedBytes: r.corruptedBytes ?? 0, ok: !!r.ok }));
    process.exit(r.ok ? 0 : 1);
  }
  let ok = 0, attempts = 0;
  for (let i = 0; i < total; i++) {
    const p = payload(tag, i);
    for (let t = 0; t < 8; t++) { attempts++;
      const r = await rpc(ip, port,
        { op: 'put', id: ids[i], payload: p, hash: sha(p) });
      if (r.ok) { ok++; break; }
      await new Promise((r2) => setTimeout(r2, 250 * (t + 1)));
    }
  }
  console.log(JSON.stringify({ probesOk: ok, probesTotal: total, attempts }));
  process.exit(ok === total ? 0 : 1);
} else { console.error('usage: serve|send|verify'); process.exit(2); }
