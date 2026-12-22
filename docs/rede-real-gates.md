# Zion — rede real: ratificação e gates (2026-12-22)

## Ratificação (gate 1)

Em 2026-12-22 Lucas ordenou prosseguir o Zion para transformar em rede
real. Fica registrado como decisão dele:

- **Canônico = handler Ed25519 em `/zion/ws`** (envelope v1 assinado,
  `scripts/railway-handler/`), com TCP newline-JSON como alvo do TCP Proxy.
- O handler HMAC deployado em `/ws` é **placeholder de liveness**: nenhum
  cliente novo sobre ele; aposentadoria após cutover provado.
- Esta ordem **não** autoriza merge, deploy, canary, soak nem uso de
  CA/genesis. Cada um exige GO específico de Lucas. Canary segue **0/72h**.
- CA/genesis sempre fora de chat e de repo. Custo zero: nenhum cartão,
  plano pago ou cobrança; se uma plataforma pedir pagamento, parar.

## O que este PR faz (gate 2)

- `scripts/railway-handler/` — handler zero-dependências (core/ws/server/
  smoke-client), fail-closed: assinatura/identidade/frescor 120 s, replay
  guard, allowlist, rate limit pré-verificação, bind público sem allowlist
  recusa subir, `official` exige identidade + genesis pin + allowlist.
  Smoke responde só `PING→PONG` assinado. Não é nó de canary, não armazena
  chunks, não substitui `PeerTransport`.
- `scripts/observador-cloudflare.js` — observador somente leitura
  (GET/HEAD no `/health`, 502 JSON em falha, sem segredo), schema dual
  transitório (`hmac-placeholder` × `ed25519-canonical`).
- `test/railway-handler.test.js` (13) e `test/observador-cloudflare.test.js`
  (7) entram na suíte do CI (`npm test`); sintaxe coberta por
  `npm run check` (raízes `src/`, `test/`, `scripts/`).
- WSS no Railway termina TLS na borda (≠ mTLS); TCP Proxy cru é o caminho
  futuro do mTLS dentro do container. Scale-to-zero: ON ok em smoke,
  **OFF obrigatório** antes de qualquer soak.

## Gates seguintes (nenhum executado neste PR)

3. **Deploy smoke Railway** (GO de Lucas, custo zero, parar se pedir
   cartão): variáveis smoke, healthcheck `/health`, TCP Proxy → 9000.
   Prova de cutover de fora: health schema novo, `smoke-client` WSS
   `/zion/ws` PASS (PONG assinado), `GET /ws` 404, smoke TCP PASS.
4. **Observador Cloudflare** (ordem explícita): deploy do Worker e
   verificação `handler_schema:"ed25519-canonical"`. Antes do gate 3, o
   esperado é `hmac-placeholder`. Observador não conta como domínio de nó;
   meta de 2 observadores independentes segue aberta.
5. **Aposentadoria do segredo HMAC** após cutover provado (dashboard;
   valor nunca em chat/repo) e remoção do ramo `hmac-placeholder`.
6. **Android 4G/5G** (aparelho de Lucas): nó em rede móvel como domínio
   de falha distinto; definir aparelho/app/bateria antes de qualquer
   janela. PC via Tailscale é outro domínio e não precisa ficar 72h
   ligado — churn é cenário normal com folga de domínios.
7. **Exposição medida <1%** nos domínios reais (simulação não basta;
   cenário D 0,52% e cauda pesada 1,83% são simulação) + preflight da
   opção B aprovado + fiação `PeerTransport`/`PeerStorageService` e mTLS
   no TCP Proxy (fatia própria com revisão).
8. **GO de canary** (Lucas, explícito): só então o relógio 72h começa,
   com scale-to-zero OFF. Até lá: **0/72h**.

Rollback de qualquer gate: remover TCP Proxy/domínio e parar o serviço;
o handler não cria estado persistente.
