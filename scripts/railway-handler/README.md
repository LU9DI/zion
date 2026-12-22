# Zion — handler Railway (WSS + TCP Proxy), sem deploy

Preparado em 2026-12-21 a partir da main `8e5bce3` (PR #256, opção B).
**Nada foi deployado. Custo: zero. Canary: 0/72h. CA/genesis: fora de
chat e de repo (nenhum material aqui).** Deploy só com aprovação de
Lucas/GPT, seguindo o roteiro abaixo.

## O que é (e o que não é)

Handler mínimo, zero dependências (Node ≥20), que fala o protocolo Zion
na borda do Railway:

- `GET /health` — heartbeat (`status: alive`, `canary: "0/72h"`, modo,
  identidade, genesis pin, regra de scale-to-zero).
- `WSS /zion/ws` — 1 mensagem WebSocket = 1 envelope assinado Zion (JSON).
- `TCP ZION_TCP_PORT` — frames JSON terminados em `\n`, como o transporte
  de pares do Zion (alvo do TCP Proxy do Railway).

Protocolo (lido como texto de `README.md`, `src/peer-transport.js`,
`src/peer-security.js`, `src/protocol-operation-validator.js` da main
`8e5bce3`; nenhum código do repo foi executado ou importado — ver
"Ressalva" abaixo): envelope v1
`{version,nodeId,timestamp,nonce,payload,publicKeyPem,signature}`,
assinatura Ed25519 sobre JSON canônico de
`{version,nodeId,timestamp,nonce,payload}`,
`nodeId = sha256(SPKI DER)` hex64, frame máx. 256 KiB, tipos padrão
`PING PONG STORE_CHUNK GET_CHUNK CHUNK_DATA MANIFEST STORE_REQUEST
STORE_RECEIPT STORE_REJECTED`, `PING/PONG = {type, nonce}` exato.

Gates fail-closed implementados: verificação de assinatura/identidade/
frescor (120 s), replay guard limitado, allowlist `trustedPeerIds`,
fila sequencial por conexão (máx. 64, overflow fecha), máx. 64 conexões,
rate limit por conexão antes da verificação, idle timeout 60 s,
heartbeat WS a cada 25 s, bind não-loopback sem allowlist **recusa
subir** (exceto smoke PING-only explícito), modo `official` exige
arquivo de identidade + arquivo de genesis + pin sha256 + allowlist.

**Não é** nó de canary, não armazena chunks e não substitui o
`PeerTransport`: em modo smoke só responde `PING→PONG` assinado e recusa
o resto (`smoke-only-ping`); em modo official despacha para um
`onMessage` injetado (default: `handler-not-wired`). A fiação com
`PeerStorageService`/`PeerTransport`, os tiers globais/subnet de rate
limit e o validador de operações com limites do genesis são a próxima
fatia, com revisão do GPT.

## WSS ≠ mTLS (decisão registrada)

- **HTTPS/WSS no Railway termina TLS na borda do Railway.** Nenhum
  certificado de cliente chega ao processo: isso **não** é o mutual TLS
  que o transporte Zion exige para pares remotos (plaintext lá é só
  loopback). WSS aqui se apoia em envelope assinado + allowlist e serve
  para smoke/relay experimental, pendente de revisão do GPT.
- **TCP Proxy do Railway repassa TCP cru** (`*.proxy.rlwy.net:porta`,
  sem UDP inbound). É o caminho para um nó real: o mTLS Zion pode
  terminar dentro do container em `ZION_TCP_PORT` numa fatia futura.
  Hoje esse porto fala o framing newline de envelopes assinados.

## Scale-to-zero (registrado)

- Smoke: pode ficar **LIGADO** (economiza o trial; o `/health` atual do
  `function-bun` custou ~US$0,04/dia ocioso, limite real é o trial de
  30 dias/US$5 sem cartão).
- **Qualquer soak real (janela 72h): DESLIGAR antes de começar.**
  Hibernação mata conexão persistente e invalida a janela. O `/health`
  expõe `scaleToZero: "on-ok-for-smoke; must-be-off-for-soak"` para a
  checagem ser mecânica. Religar canary continua exigindo exposição
  medida <1% + GO de Lucas; este handler não muda o 0/72h.

## Rodar e testar localmente

```sh
cd ~/workspace/zion-opcao-b/railway-handler
node --test handler.test.mjs        # 13/13 (2026-12-21)
HOST=127.0.0.1 PORT=18080 ZION_TCP_PORT=19000 \
  ZION_SMOKE_ONLY=1 ZION_EPHEMERAL_IDENTITY=1 node server.mjs
curl -s http://127.0.0.1:18080/health
node smoke-client.mjs ws://127.0.0.1:18080/zion/ws    # PASS
node smoke-client.mjs tcp://127.0.0.1:19000            # PASS
```

Identidade efêmera é só para smoke/teste: muda a cada boot, não é
identidade de CA/genesis e não deve ser allowlistada por ninguém.

## Variáveis

| Variável | Smoke Railway | Official (futuro, com custódia) |
|---|---|---|
| `HOST` | `0.0.0.0` | `0.0.0.0` |
| `PORT` | injetada pelo Railway (não definir) | idem |
| `ZION_TCP_PORT` | `9000` | `9000` |
| `ZION_SMOKE_ONLY` | `1` (PING-only) | ausente |
| `ZION_EPHEMERAL_IDENTITY` | `1` | proibida |
| `ZION_TRUSTED_PEER_IDS` | opcional (hex64, vírgulas) | obrigatória |
| `ZION_HANDLER_MODE` | `smoke` (default) | `official` |
| `ZION_IDENTITY_KEY_FILE` | — | caminho do PEM Ed25519 fora do repo |
| `ZION_GENESIS_FILE` + `ZION_GENESIS_SHA256` | — | arquivo + pin hex64 |

Como identidade/genesis chegam ao container (volume, secret file,
variável secreta) é decisão de custódia de Lucas/GPT — nunca commitar,
nunca colar em chat. O handler só lê caminho de arquivo e nunca loga
conteúdo de chave/genesis (só `nodeId` público e status do pin).

## Roteiro de deploy (só com aprovação Lucas/GPT)

1. Pré-voo: `node --test handler.test.mjs` verde; preflight da opção B
   (`../preflight-opcao-b.mjs`) sem reprovação nova; confirmar trial
   Railway ativo, sem cartão cadastrado — **se pedir cartão, parar**.
2. Publicar o código: PR rotineiro no `LU9DI/zion` com esta pasta
   (merge só com CI verde) **ou** upload direto da pasta via Railway
   CLI/dashboard com login de Lucas. Nada disso foi feito ainda.
3. Serviço Railway: root directory = pasta do handler,
   start `node server.mjs`, healthcheck path `/health`
   (ver `railway.toml.example`; conferir nomes no dashboard).
4. Variáveis da coluna "Smoke Railway" acima.
5. Networking: gerar domínio HTTPS (para `/health` + WSS) e adicionar
   **TCP Proxy** apontando para a porta interna `9000`
   (anotar `dominio:porta` externo resultante).
6. Scale-to-zero: deixar ligado neste smoke; registrar o estado.
7. Verificar (de fora): `curl https://<dominio>/health` →
   `alive` + `0/72h`; `node smoke-client.mjs wss://<dominio>/zion/ws`
   → PASS; `node smoke-client.mjs tcp://<proxy-dominio>:<porta>` → PASS.
   PASS prova envelope/framing, **não** prova nó de canary.
8. Medir custo ocioso por 24h e comparar com ~US$0,04/dia do smoke
   anterior; se o consumo projetado ameaçar os US$5/30 dias, desligar.
9. Rollback: remover TCP Proxy + domínio e parar o serviço; nenhum
   estado persistente é criado por este handler.

Antes de qualquer soak: scale-to-zero **OFF**, allowlist real,
identidade/genesis com custódia definida, exposição medida <1%,
preflight aprovado e GO explícito — nessa ordem, sem atalho.

## Ressalva de processo

O clone raso de `LU9DI/zion` em `/tmp` (main `8e5bce3`) falhou numa
checagem de risco de execução do ambiente; por isso nenhum código,
hook, script ou teste do repo foi executado/importado, e nenhum PR foi
aberto nesta fatia. O handler é standalone e foi validado só contra os
fatos de protocolo lidos como texto + testes próprios. Integrar ao repo
(PR + CI) precisa da aprovação de Lucas para processar o conteúdo do
repo, além da revisão rotineira do GPT.
