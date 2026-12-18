# Canário externo 72h: definição executável (sem contratar/gastar)

Fecha o que faltava entre `docs/canary-72h.md` (plano + equivalente
local) e `docs/canary-runbook.md` (autorização + drills): custo, taxa
de erro, latência, recuperação, custódia/renovação da CA e kill
criteria como **limiares numéricos pré-fixados em código**
(`src/external-canary-72h.js`, `CANARY_72H_LIMITS`), validados antes
de qualquer gasto. Nada aqui contrata host, reserva região, gasta,
expõe serviço ou segura chave: provedores/regiões são **opções**
(`CANARY_HOST_OPTIONS`: hetzner, vultr, digitalocean, akamai-linode,
ovhcloud, cada um com ≥3 regiões) a re-verificar em disponibilidade e
preço no momento da autorização. Escolha final segue do operador.

## Limiares pré-fixados (config só pode apertar, nunca afrouxar)

| Item | Limiar |
|---|---|
| Duração / hosts | 72h exatas; 3 hosts, 3 provedores e 3 regiões distintos, 1 `bootstrap+relay` + 2 `bootstrap` |
| Teto de custo | cap da config ≤ **US$ 60** (teto duro) e custo estimado (hosts + outros) ≤ cap; gasto real > cap reprova |
| Disponibilidade control-plane / probe horário | ≥ 0,99 / ≥ 0,99 |
| Taxa de erro (falhas/tentativas, control+probe) | ≤ 0,01 |
| Latência | p50 ≤ 250 ms, p95 ≤ 750 ms, p99 ≤ 1.500 ms |
| Relay-first (entrega NAT via relay) | ≥ 0,99 |
| Não autenticados admitidos | = 0 |
| Recuperação | reconnect < 15 s; auto-reparo sem intervenção ≤ 60 s (H24 e H48); drills em H24/H48/H72 |
| Manifestos | reemissão ≤ 45 min (TTL 1h, margem ≥ 15 min) |
| CA | raiz **offline** (`custody: offline-root`, nunca num host), fingerprint SHA-256 obrigatória, folha por host com validade ≥ 96h (72h + 24h), renovação iniciada ≥ 24h antes de expirar, revogação via trust manifest |
| Kill criteria | 6 gatilhos obrigatórios (admissão não autenticada, rollback de manifesto aceito, disponibilidade < 0,99 em janela móvel de 6h, suspeita de comprometimento de host, idem CA, cap de custo estourado), ação `kill-switch-then-destroy`, resposta ≤ 15 min |

## Validador

`validateExternalCanaryConfig(config)` → `{ ok, errors, summary }`,
fail-closed e sem lançar em entrada malformada: recusa acima do teto
(cap > US$ 60 ou estimativa > cap), sem CA completa, sem kill criteria
completos, limiar afrouxado/ausente, host repetido em
nome/provedor/região, duração ≠ 72h e campo desconhecido. `summary`
expõe a aritmética (estimativa, cap, folga) para auditoria antes do
gasto. `evaluateExternalCanary72h(metrics, budgetCapUsd)` avalia as
métricas gravadas contra os mesmos limiares (métrica ausente =
reprova), incluindo erro/latência/custo real, que o gate anterior
(`evaluateCanaryGates`) não cobria.

Exemplo de config válida: fixture `good()` em
`test/external-canary-72h.test.js` (estimativa US$ 17, cap US$ 30,
folga US$ 13 — valores de exemplo, não cotação).

## O que continua decisão do operador

Contratar ou não, quais 3 hosts/provedores/regiões das opções, cap
dentro do teto, quem custodia a raiz da CA e a chave do operador,
gênese/governança e TTL de anúncio. Um passe é evidência para decisão
de alpha fechado; não torna modo público padrão nem prova NAT direto.
