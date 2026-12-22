// Observador Zion (Cloudflare Worker) - somente leitura, sem CA/genesis, canary 0/72h
// GET/HEAD apenas: 1 probe GET no /health do handler Railway, sem repassar
// metodo/corpo/headers do chamador e sem nenhum segredo. Upstream fora do
// ar ou JSON invalido vira 502 com handler_ok:false (nunca excecao).
//
// Schema dual transitorio (rodada 3, 2026-12-21): o placeholder HMAC hoje
// no ar responde {ok:true}; o handler canonico Ed25519 (railway-handler/)
// responde {status:'alive', service:'zion-railway-handler', canary:'0/72h'}
// e NAO tem campo `ok`. Aceitar so `ok` faria o observador dar 502 apos o
// cutover. `handler_schema` expoe qual dos dois respondeu, para o cutover
// ser provavel de fora. Apos o cutover confirmado, remover o ramo HMAC
// (gate Lucas/GPT, ver CHECKLIST-GATES.md).
export default { async fetch(req, env) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    return Response.json(
      { observer: 'cloudflare', canary: '0/72h', handler_ok: false, error: 'method-not-allowed', ts: new Date().toISOString() },
      { status: 405, headers: { allow: 'GET, HEAD', 'cache-control': 'no-store' } },
    );
  }
  try {
    const r = await fetch('https://function-bun-production-7227abfe.up.railway.app/health', {
      signal: AbortSignal.timeout(5000),
    });
    const j = await r.json();
    const schema = j?.status === 'alive' && j?.service === 'zion-railway-handler'
      ? 'ed25519-canonical'
      : j?.ok === true
        ? 'hmac-placeholder'
        : 'unknown';
    const ok = r.ok && schema !== 'unknown';
    return Response.json(
      { observer: 'cloudflare', canary: '0/72h', handler_ok: ok, handler_schema: schema, upstream_status: r.status, ts: new Date().toISOString() },
      { status: ok ? 200 : 502, headers: { 'cache-control': 'no-store' } },
    );
  } catch {
    return Response.json(
      { observer: 'cloudflare', canary: '0/72h', handler_ok: false, handler_schema: 'unknown', error: 'upstream-unreachable', ts: new Date().toISOString() },
      { status: 502, headers: { 'cache-control': 'no-store' } },
    );
  }
} }
