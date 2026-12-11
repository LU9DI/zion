# Benchmark loopback: fetch sequencial × paralelo — 2026-12-11

Script: `pesquisa/benchmarks/parallel-chunk-fetch-loopback.mjs`
(motivo: o inventário de ideias registrou que o PR #75 mergeou o leitor
paralelo sem nenhuma medição de vazão; este é o próximo passo especificado).

Ambiente: Node v24.22.1, linux/x64, VM compartilhada (1,5 CPU), todos os
peers no mesmo processo, loopback 127.0.0.1, limiters de taxa generosos
injetados (ver ressalvas no cabeçalho do script). Mediana de 5 rodadas após
1 de aquecimento; todo chunk reverificado por SHA-256.

## 4 peers × 32 chunks × 256 KiB (8 MiB)

| modo | mediana | MiB/s | vs sequencial-1-peer |
|---|---|---|---|
| sequential-1-peer | 457,9 ms | 17,5 | 1,00× |
| sequential-round-robin | 416,2 ms | 19,2 | 1,10× |
| parallel-c1 | 545,4 ms | 14,7 | 0,84× |
| parallel-c2 | 539,7 ms | 14,8 | 0,85× |
| parallel-c4 | 556,5 ms | 14,4 | 0,82× |

## 4 peers × 16 chunks × 1 MiB (16 MiB)

| modo | mediana | MiB/s | vs sequencial-1-peer |
|---|---|---|---|
| sequential-1-peer | 992,3 ms | 16,1 | 1,00× |
| sequential-round-robin | 1071,1 ms | 14,9 | 0,93× |
| parallel-c1 | 1044,0 ms | 15,3 | 0,95× |
| parallel-c2 | 792,1 ms | 20,2 | 1,25× |
| parallel-c4 | 700,3 ms | 22,8 | 1,42× |

## Leitura honesta

- Neste arranjo o gargalo é CPU de um único processo (assinatura/verificação
  Ed25519 e base64 por parte de 96 KiB), compartilhada entre cliente e os
  4 servidores. Paralelismo não cria CPU: com chunks de 256 KiB ele até
  atrapalha (contenção); com 1 MiB ganha até 1,42× em c4.
- A variância entre rodadas é alta (ex.: 349–730 ms em parallel-c1 de
  256 KiB); trate os números como ordem de grandeza, não como promessa.
- Nada aqui mede rede real: sem latência WAN, TLS, NAT ou peers em hosts
  distintos, onde o paralelismo entre peers tende a valer mais. Também não
  vale sob os limiters padrão de admissão (tier de identidade de 5 frames/s
  não autenticado e 100/s autenticado estrangulariam antes).
- Conclusão prática: manter `concurrencyPerPeer` padrão 2 é razoável;
  aumentar só ajuda com chunks grandes. O ganho real do PR #75 segue sendo
  resiliência (retentativa em outro peer, cancelamento), não vazão provada
  em loopback.
