# WAN local: run multi-nó loopback, custo zero

Ordem adotada: estabilização → **WAN local** → canário externo 72h.
Este é o passo do meio: evidência local honesta antes de qualquer
gasto ou host externo. Nada aqui contrata, gasta, faz deploy ou abre
socket fora de `127.0.0.1`.

## O que roda

`npm run wan:local` (`scripts/local-wan.mjs` → `src/local-wan.js`):
5 nós por padrão (3–9), cada um um servidor TCP real em loopback com
porta efêmera. Probes autenticadas (HMAC com chave efêmera do
processo, sequência anti-replay, hash do payload) entre todos os
pares ordenados, com impairment **simulado e rotulado** aplicado no
processo antes do envio: atraso base 30 ms + jitter até 20 ms +
queda determinística a cada 7 tentativas, com retry limitado
(3 tentativas). Depois: drill de estranho (tag forjada nunca é
admitida), drill de replay (frame repetido é rejeitado) e drill de
recuperação (nó derrubado, probe falha observada, nó reiniciado,
tempo até o primeiro probe ok medido).

Métricas: taxa de erro/entrega após retries, latência p50/p95/p99
(wall clock, incluindo o atraso simulado), tempo de recuperação,
quedas simuladas/retries, não-autenticados admitidos (tem que ser 0).

## Porteira: evidence_manifest/v1

O run emite um manifesto `evidence_manifest/v1` com
`runKind: 'local-wan'` e o veredito sai só de
`validateEvidenceManifest` — limiares pré-fixados em
`LOCAL_WAN_LIMITS` (erro ≤ 1%, entrega ≥ 99%, p50/p95/p99 ≤
250/750/1500 ms, recuperação ≤ 15 s, custo exatamente zero; config
pode apertar, nunca afrouxar), ledger baseline+recovery amarrado às
métricas (anti cherry-picking) e hashes SHA-256 dos artefatos.

## O que isso NÃO prova (restrições forçadas)

O melhor veredito possível de um run local é
**`pass-with-restrictions`** — nunca `pass` limpo, que fica reservado
ao canário externo. As restrições são forçadas pelo validador, não
só declaradas: loopback apenas (WAN externa não provada),
impairment simulado em processo (não é caminho LAN/WAN real) e nada
sobre NAT, alcançabilidade pública ou as 72h. Claim de WAN externa
(`externalWanProven: true`, escopo diferente), bind fora de loopback,
modo pago ou limiar afrouxado ⇒ `blocked`.

Um `pass-with-restrictions` aqui é evidência para o operador decidir
sobre o canário 72h; não autoriza gasto, não substitui o canário e
não torna modo público padrão.

## Diagnóstico 203/204 (2026-12-18)

Repetições custo zero alternaram 204/204 e 203/204 com o mesmo seed:
`attempts` 237 vs 236 e `simulatedDrops` 33 nos dois casos provam que
a única falha teve as 3 tentativas no slot global `attempts % 7 == 0`
(`simulated-drop-exhausted`), por escalonamento dos links paralelos —
não timeout, rejeição nem corrupção. O manifesto agora classifica toda
falha, exige `corruptedBytes: 0`, recuperação completa de todos os
pares após o restart da vítima e provenance (`dirty:false`,
`inputsSha256`, seeds, ambiente); qualquer desvio é `blocked`.
