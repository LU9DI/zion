# Canário Zion R$0 — Render workspace existente (preparado, NÃO lançado)

Regra Lucas: **sem conta nova, sem cartão, custo exatamente R$0.**
Nada aqui lança sozinho: deploy e janela só após aprovação final do Lucas
com data/hora. Conta separada para fugir de limite: proibido.

## Arquitetura (hub-and-spoke declarado, não malha direta)

- Nó 1: PC Lucas, fibra residencial — disca WSS outbound.
- Nó 2: celular 4G/5G, Wi-Fi OFF, outro ASN, atrás de CGNAT — disca
  WSS outbound (sem inbound, sem port-forward).
- Nó 3/hub: Render free web service **no workspace existente**,
  endpoint público WSS, ASN distinto. Relaya fragmentos entre nós
  autenticados; recuperação só conta com peer-ack, nunca ack do hub.
- Veredito máximo: `pass-with-restrictions` (hub-and-spoke declarado).

## Teto duro R$0

- Render free: 0,1 CPU, 512 MB, 750 h/mês/workspace, 5 GB banda,
  dorme após 15 min sem entrada (keepalive do nó 1 a cada 7 min em `/healthz` + probes mantêm acordado;
  72h = 72 das 750 h compartilhadas — confirmar folga do Filtra).
- Script aborta ao passar **500 MB** de tráfego acumulado (hub e cada
  cliente), muito abaixo dos 5 GB: mesmo se o workspace tiver cartão,
  não há cobrança. Conferir cartão/horas/banda antes do H0.
- Estimativa 72h: ~26 MB total, teto de desenho <2 GB com folga dos 5 GB free; cap duro continua 500 MB. Custo esperado: R$0 exato.

## Preparação (só após aprovação final da janela)

1. No workspace Render existente: New → Web Service → repo Zion,
   plano Free, sem disco persistente, `PORT` dinâmica do Render, start command `node scripts/canary-render-hub.mjs`,
   env `ZION_CANARY_TOKEN` (>=32 chars, fora de banda, nunca no Git).
   Não criar conta, não adicionar cartão.
2. Nó 1 e Nó 2 (Node >=22; celular via Termux):
   `ZION_CANARY_TOKEN=... node scripts/canary-zero-cost-node.mjs --execute --role=node1-pc --hub=wss://<servico>.onrender.com/canary --duration-min=4320 --interval-ms=30000 --distinct-asns=3 --manifest-out=manifest-node1.json`
   (nó 2: `--role=node2-phone-4g`). Dry-run é o padrão sem `--execute`.
3. Atestar 3 ASNs (IP público de cada ponta) antes do H0.

## Critérios bloqueantes (pré-registrados)

- `corruptedBytes == 0`; fragmentos recuperados 100% (peer-ack).
- Recuperação após queda/troca de IP 100%, com ≥1 drill deliberado
  por par (modo avião 60 s no celular; reiniciar script no PC).
  Zero drills = reprovado.
- Não autenticado admitido == 0; replay recusado (HMAC + seq).
- Tráfego ≤500 MB; custo R$0; nenhuma conta criada; nenhum cartão.
- Restart/spin-down do Render registrados como gap/sessão nova; recuperação pós-restart 100% exigida. Horas em dois números sempre: acumuladas E maior trecho contínuo,
  com sessões/gaps. Com Render+PC+celular ligados, 72h contínuas são
  possíveis; qualquer gap rebaixa o claim, sem inflar.
- Parar na hora se: tráfego >500 MB, workspace sem horas/banda,
  cobrança qualquer, ou Lucas mandar parar.

## Estado

Preparado e testado localmente (hub + 2 clientes loopback).
**Não lançado**: sem deploy no Render, sem janela marcada.
Falta só aprovação final do Lucas: janela de início, aparelho nó 2,
token fora de banda, SHA congelado.
