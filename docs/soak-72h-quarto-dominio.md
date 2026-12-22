# Zion — 4º domínio + soak 72h: pacote pronto, lançamento é gate de Lucas

Estado honesto em 2026-12-22: canary **0/72h NO-GO**, nenhum soak
rodando, nenhum host/conta criado por este pacote, custo US$0.
Observador Cloudflare não conta como domínio de nó; Railway smoke
Ed25519 é PING-only com chave efêmera e scale-to-zero ligado (ok em
smoke, **OFF obrigatório** antes de qualquer soak —
`docs/rede-real-gates.md` gate 8).

## O que já está provado (não repetir, não inflar)

- **N1–N4 netns/netem**: harness em `scripts/netns-netem.mjs` +
  `.github/workflows/netns-netem.yml`, gate pré-registrado de
  **0 bytes corrompidos e 100% de recuperação** em todo estágio
  (N1 LAN limpa, N2 `delay 120ms 30ms loss 1%`, N3
  `delay 200ms 80ms loss 5% duplicate 1% reorder 2%`, N4 partição
  `loss 100%` + restaura N2). Registro consolidado
  `pass-with-restrictions` em
  `docs/evidence-manifest-n1-n4-consolidated.json` (run verde
  50358530757, merge `f571917`); execuções verdes posteriores no
  workflow. Um host só: não prova host/ISP/NAT/jurisdição distintos
  nem WAN. Reexecutar: `workflow_dispatch` em `netns-netem.yml`
  (`full=true` = perfil completo) ou local com
  `sudo node scripts/netns-netem.mjs --full --out manifest.json`.
- **Preflight/julgamento executáveis** (este PR):
  `src/soak-72h-packet.js` + `scripts/soak-preflight.mjs`
  (dry-run, sem rede/host/deploy) +
  `test/soak-72h-packet.test.js`. Critérios fixos antes de medir:
  4 domínios com ASN e provider distintos, `scaleToZero: false`
  explícito em todos, custo exatamente US$0 sem cartão, evidência
  netem N1–N4 verde, exposição **medida** <1% (simulação não basta),
  pin do genesis e fingerprint da CA só como SHA-256 (material
  CA/genesis nunca em chat/repo/config), GO explícito de Lucas com
  timestamp. Evidência do soak: 72h **contínuas** (janelas acumuladas
  não contam como contínuas), 0 bytes corrompidos, recuperação
  100%, 0 não-autenticados admitidos, checkpoints horários sem gap
  >75min, atestado scale-to-zero OFF dos 4 domínios. Melhor
  veredito: `pass-with-restrictions`.

## Decisão de Lucas: onde mora o 4º domínio

Nenhuma opção abaixo foi criada/assinada; disponibilidade e preço
devem ser reverificados no GO, e qualquer pedido de cartão/plano
pago = parar (custo zero absoluto).

| opção | scale-to-zero | custo | ressalva |
|---|---|---|---|
| AWS t4g.micro (free tier) | VM sempre ligada (não dorme) | US$0 só dentro do free tier vigente | conta/cartão podem ser exigidos no cadastro — gate de Lucas |
| Oracle Cloud Always Free (ARM) | VM sempre ligada | US$0 no Always Free | cadastro/capacidade historicamente travam; reverificar |
| Render (workspace existente) | Free dorme ~15min idle: **não serve p/ soak** sem plano pago | Free US$0 mas dorme | pacote smoke pronto fora do repo; soak exigiria pago = fora do custo zero |
| Railway (serviço smoke existente) | desligar scale-to-zero no serviço | crédito/uso a reverificar; parar se cobrar | mesmo provider do domínio smoke: independência menor |

Recomendação técnica (decisão é de Lucas): VM sempre ligada de
provider distinto dos demais domínios (AWS t4g.micro ou Oracle
Always Free), porque soak com host que dorme não mede soak.

## Sequência no GO (nenhum passo executado aqui)

1. Lucas escolhe provider do 4º domínio e registra GO explícito;
   reverificar custo US$0/sem cartão na tela de criação, parar se
   pedir pagamento.
2. Criar host, desligar scale-to-zero/sleep, registrar ASN/região
   medidos (não assumidos) e preencher o config do preflight.
3. Rodar `node scripts/soak-preflight.mjs <config.json>` — só
   prosseguir com `ready: true`.
4. Subir nó com genesis pinado + CA fora de chat/repo (só
   fingerprint/pin no config), exposição medida <1% antes do H0.
5. 72h contínuas com checkpoints horários; kill criteria de
   `docs/netns-netem-canary.md` valem (não-autenticado admitido,
   byte corrompido, fragmento não recuperado, segredo em log,
   cobrança/cartão = parar e preservar evidência).
6. Julgar com `judgeSoakEvidence`; promoção de canary e qualquer
   claim WAN seguem gates separados de Lucas.
