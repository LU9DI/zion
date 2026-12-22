// Testes locais do observador (mock de fetch, zero rede, zero segredo).
// Rodar: node --test observador.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../scripts/observador-cloudflare.js';

const realFetch = globalThis.fetch;
function mockUpstream(handler) {
  globalThis.fetch = async (...args) => handler(...args);
}
test.afterEach(() => { globalThis.fetch = realFetch; });

const get = () => new Request('https://observer.example/', { method: 'GET' });
const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

test('placeholder HMAC {ok:true} -> 200 hmac-placeholder', async () => {
  mockUpstream(() => json({ ok: true, service: 'zion-handler', canary: '0/72h' }));
  const r = await worker.fetch(get(), {});
  const j = await r.json();
  assert.equal(r.status, 200);
  assert.equal(j.handler_ok, true);
  assert.equal(j.handler_schema, 'hmac-placeholder');
  assert.equal(j.canary, '0/72h');
});

test('canonico Ed25519 {status:alive} sem ok -> 200 ed25519-canonical', async () => {
  mockUpstream(() => json({ status: 'alive', service: 'zion-railway-handler', canary: '0/72h' }));
  const r = await worker.fetch(get(), {});
  const j = await r.json();
  assert.equal(r.status, 200);
  assert.equal(j.handler_ok, true);
  assert.equal(j.handler_schema, 'ed25519-canonical');
});

test('schema desconhecido -> 502 handler_ok:false', async () => {
  mockUpstream(() => json({ hello: 'world' }));
  const r = await worker.fetch(get(), {});
  const j = await r.json();
  assert.equal(r.status, 502);
  assert.equal(j.handler_ok, false);
  assert.equal(j.handler_schema, 'unknown');
});

test('upstream HTTP 500 mesmo com ok:true -> 502', async () => {
  mockUpstream(() => json({ ok: true }, 500));
  const r = await worker.fetch(get(), {});
  const j = await r.json();
  assert.equal(r.status, 502);
  assert.equal(j.handler_ok, false);
  assert.equal(j.upstream_status, 500);
});

test('upstream fora do ar -> 502 sem excecao', async () => {
  mockUpstream(() => { throw new Error('down'); });
  const r = await worker.fetch(get(), {});
  const j = await r.json();
  assert.equal(r.status, 502);
  assert.equal(j.handler_ok, false);
  assert.equal(j.error, 'upstream-unreachable');
});

test('JSON invalido -> 502 sem excecao', async () => {
  mockUpstream(() => new Response('not-json', { status: 200 }));
  const r = await worker.fetch(get(), {});
  const j = await r.json();
  assert.equal(r.status, 502);
  assert.equal(j.handler_ok, false);
});

test('POST -> 405 sem chamar upstream', async () => {
  let called = false;
  mockUpstream(() => { called = true; return json({ ok: true }); });
  const r = await worker.fetch(new Request('https://observer.example/', { method: 'POST' }), {});
  assert.equal(r.status, 405);
  assert.equal(called, false);
});
