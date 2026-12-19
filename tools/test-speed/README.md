# Zion — protocolo test-speed (otimização de tempo de testes)

Integrado ao repo em `tools/test-speed/` (2026-12-19). Protótipo stdlib
em Python, 16 testes (`python3 -m unittest` aqui; também roda no
`npm test` via `test/test-speed-protocol.test.js`, sem tocar em
`.github/workflows`). Nada é disparado na nuvem/browser/workflow por
este protocolo: sem smoke cloud, sem deploy, sem gasto.

**Regra Lucas 2026-12-19 (protege o contador de 72h): triagem/smoke
credita 0h sempre.** Nenhum estágio de triagem (pré-voo, smoke, curta,
ensaio de 295 min) soma horas em nenhuma combinação de
veredito/duração/gate; hora gravada em ledger/cache de triagem é
ignorada. Só o agregador de janela válida
(`ladder.aggregate_credited_hours`) soma, recalculando do bruto, e só
janela canary completa válida com o gate estrutural aberto. Gate
estrutural segue **BLOCKED** e o canary segue **0/72h** (abaixo).

Estado de partida (dado): canary 0/72h válidas; janelas GH Actions até
295 min, cron 5h; 2 ASNs = teto pass-with-restrictions; cap 500MB;
exposição caso-base 0,063%, pior caso 5,75% vs teto 1,0%; estrutural
redundância 0,501% / rotação 0,409% com premissas não medidas; 72h
travado até pior caso <1,0% e premissas medidas; smoke 5 min liberado;
NODATA nunca PASS; agregador endurecido contra inflação de horas.

## 1. Escada de validação (critérios pré-fixados, `ladder.py`)

| Estágio | Duração | Go exige (tudo) | Crédito |
|---|---|---|---|
| 0. Pré-voo local | ~2 min | manifesto/config íntegros; modelo recalculado; status das premissas conhecido | 0h |
| 1. Smoke | 5 min | hub ok; peers ≥2; ASNs ≥2; drill write/read/delete fecha; corrupted=0; zero NODATA | 0h |
| 2. Janela curta | ~45 min | smoke ok + ≥30 sondas deleção e ≥30 eviction, 0 resíduos | 0h |
| 3. Janela 295 min (ensaio) | 295 min | curta ok; checkpoints limpos | 0h se gate 72h fechado |
| 4. Acumulado 72h | janelas 295 min | gate estrutural aberto (abaixo) + janela completa válida | 295/60 h/janela |

Gate estrutural do estágio 4, independente da triagem: pior caso de
exposição <1,0% **e** premissas medidas. Hoje: 5,75% e não medidas →
**BLOCKED** (teste `test_gate_blocked_by_current_numbers`). Triagem
passando nunca abre esse gate nem conta hora — só autoriza gastar o
próximo estágio. Com o gate fechado, estágios 1–3 são diagnóstico puro;
é exatamente aí que a economia mora: não queimar 295 min para descobrir
o que 5 min mostravam.

Anti-overhead: smoke+curta rodam após mudança (commit/config/premissa)
ou após janela inválida. Em regime estável, janela de canary vai direto,
protegida só pelos checkpoints de parada cedo. Sem isso, triagem vira
custo fixo (ver simulação, cenário 0% de falha: −16,9%).

## 2. Parada cedo dentro da janela (`early_stop`, checkpoint a cada 5 min)

Aborta e libera o runner, janela inválida, **0h creditadas** (sem crédito
parcial — corrupção descoberta tarde pode ter começado cedo; segmento
selado só se pré-registrado um dia, decisão do Lucas):

- `corrupted > 0` ou corrupted desconhecido (NODATA);
- 3 checkpoints consecutivos sem dado;
- hub fora ≥15 min, ou deleção verificada falhando 3× (drill impossível);
- uso ≥95% do cap de 500MB;
- ASNs <2 após 15 min de janela.

## 3. Cache/reuso entre janelas (`cache_manifest.py`)

Cacheável (determinístico): dependências, artefato buildado, fixtures
sintéticas, template de manifesto. **Nunca** cacheável: veredito, horas
creditadas, liveness de peer, prova de deleção, resultado de drill,
medição de exposição — restaurar cache não é evidência.

Chave = hash de commit + config + limiares + parâmetros do modelo +
versão do dataset de premissas + ambiente do runner. Mudou qualquer um
→ miss. Hash de artefato divergente, manifesto vazio ou cache >7 dias →
fail-closed (rebuild), nunca PASS. Ledger append-only por janela
(id, estágio, início/fim, veredito, motivo de abort, hashes, ponteiro
para métricas brutas); `credited_hours` nasce `None` e só o agregador
preenche, recalculando do bruto — total em cache/ledger nunca é fonte.

## 4. Medir premissas barato, antes do canary longo (`premise_estimators.py`)

Regra: entra no modelo o **limite superior** de confiança (95%), não a
estimativa pontual. Amostra pré-fixada antes de rodar (parar quando o
limite cruza = optional stopping, infla confiança). Unidade amostral é
o objeto/peer, não a sonda repetida no mesmo objeto (correlação).

- **Deleção verificada**: plantar objetos-canário minúsculos únicos,
  deletar, sondar réplicas conhecidas + amostra de peers. 0 resíduos em
  n objetos ⇒ taxa residual ≤ ~3/n: 60→5%, 150→2%, 300→1%, 600→0,5%.
  300 objetos de 4KB ≈ 1,2MB, desprezível vs cap 500MB. Cabe na curta.
- **Eviction**: mesmos objetos, sondagem de recuperação em intervalos
  logarítmicos; fração evictada antes de T com limite Wilson superior;
  censura registrada (objeto vivo no fim não é "nunca evicta").
- **λ (falha/churn por peer-hora)**: colher join/leave dos logs que
  smoke/curta/janelas já produzem, com denominador em peer-horas,
  **agrupado no ledger entre janelas**. Honestidade: curta isolada é
  fraca — 10 peers × 45 min = 7,5 peer-h, 0 eventos ⇒ λ ≤0,40/peer-h.
  Para λ ≤0,01/peer-h são ~300 peer-h sem evento (ex.: 20 peers por
  15h de relógio, somando janelas). Não prometer λ apertado em 45 min.
- **Ordem por valor de informação**: primeiro análise de sensibilidade
  local do modelo — qual premissa empurra 0,501%/0,409% para o pior caso
  5,75%? Medir essa primeiro; as outras podem nem precisar de precisão.

## 5. Economia estimada (cenários rotulados, não medição — `simulate_savings.py`)

Minutos de runner esperados por tentativa; hipóteses de detecção são
chutes a trocar pelo histórico real de janelas:

| p(falha) | det. smoke | det. curta | baseline | escada | economia |
|---|---|---|---|---|---|
| 20% | 50% | 70% | 295 | 282 | 4,3% |
| 30% | 50% | 70% | 295 | 251 | 14,9% |
| 50% | 50% | 70% | 295 | 188 | 36,1% |
| 50% | 70% | 80% | 295 | 183 | 38,1% |
| 80% | 70% | 80% | 295 | 85 | 71,1% |
| 0% | — | — | 295 | 345 | −16,9% (overhead; mitigado pelo anti-overhead) |

Fatos aritméticos: 72h válidas = mínimo 15 janelas cheias de 295 min
(73,8h de runner) se todas válidas; cron 5h sequencial ⇒ ≥75h de relógio
no melhor caso. Janela fadada barrada no smoke economiza ~290 min de
runner e ~5h de fila do cron; na curta, ~245 min; abort por checkpoint
aos 30 min economiza ~265 min vs queimar a janela. Cache: economia =
setup × hit-rate por janela (ex. hipotético: setup 10 min, hit 80% ⇒
8 min/janela, ~2h nas 15 janelas) — setup real não medido aqui.

## 6. Riscos

- Triagem virar gate disfarçado: mitigado por crédito 0h e gate
  estrutural separado, ambos testados.
- Crédito parcial pós-abort inflar horas: proibido no protótipo.
- Cache envenenado/velho mascarar mudança: chave cobre limiar/modelo,
  hash confere na restauração, fail-closed.
- Sondas correlacionadas inflarem n: unidade = objeto/peer.
- Optional stopping nas premissas: n pré-fixado.
- λ subestimado por janela curta: limite superior + pooling no ledger.
- Overhead em regime estável: triagem só após mudança/falha.
- 2 ASNs seguem teto pass-with-restrictions: escada não muda isso;
  smoke só evita gastar janela quando nem os 2 aparecem.

## Arquivos

- `ladder.py` — escada, parada cedo, gate 72h, crédito de horas e o
  agregador único (`aggregate_credited_hours`); triagem = 0h sempre
- `cache_manifest.py` — chave/validação de cache, ledger de janela
- `premise_estimators.py` — regra de três, λ, Wilson, tamanhos de amostra
- `simulate_savings.py` — cenários de economia (estimativa)
- `test_prototype.py` — 16 testes, incluindo NODATA≠PASS, gate bloqueado
  com os números atuais (5,75% vs 1,0%) e triagem creditando 0h em
  toda combinação (incl. hora inflada gravada, ignorada pelo agregador)
