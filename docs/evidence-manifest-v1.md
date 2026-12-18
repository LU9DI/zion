# evidence_manifest/v1: porteira dura do canário 72h

Ordem adotada: estabilização → WAN local → canário 72h. Custo zero é o
padrão aprovado; gasto pago (teto duro US$ 60) só com aprovação
explícita do operador — nunca inferida, nunca contratado por este gate.

`src/evidence-manifest.js` (`validateEvidenceManifest`) é o único
caminho de veredito: um manifesto amarra config
(`external-canary-72h`), ledger horário (`canary-evidence-ledger`),
métricas agregadas, hashes dos artefatos (`config`/`ledger`/`metrics`,
SHA-256 + bytes), commit (40 hex) e declaração de custo. Fail-closed,
sem lançar, nada contrata/gasta/expõe; campo com cara de segredo
(`token`, `secret`, `password`, `privateKey`, `credential`) bloqueia.

## Vereditos separados (nunca fundir)

| Veredito | Significado |
|---|---|
| `blocked` | qualquer erro duro: schema/campo/commit/hash inválido, sub-gate reprovado, métricas ≠ soma do ledger (anti cherry-picking), custo real ≠ custo final do ledger, modo `paid` sem `spendApprovedByOperator: true`, gasto não declarado em modo `zero`, cap > US$ 60 ou custo > cap |
| `pass-with-restrictions` | sem erro duro, mas margem fina (disponibilidade a <0,5pp do piso 0,99, latência >90% do teto, folga de custo <10% do cap), restrição declarada, ou run pago aprovado. **Não é pass**: reportar sempre com as restrições anexadas |
| `pass` | zero erros **e** zero restrições |

Restrição nunca sobe para pass em silêncio; bloqueado nunca desce para
restrição. Um passe (com ou sem restrição) é evidência para decisão do
operador sobre alpha fechado; não autoriza gasto futuro, não prova NAT
direto e não torna modo público padrão.

## runKind local-wan (mesma porteira, teto de veredito)

`runKind: 'local-wan'` (docs/local-wan.md) passa por este mesmo
validador com limiares pré-fixados próprios (`LOCAL_WAN_LIMITS`,
custo exatamente zero), mas **nunca** recebe `pass` limpo: loopback +
impairment simulado não prova WAN externa, NAT, alcançabilidade
pública nem o canário 72h, e essas restrições são forçadas pelo
validador. Claim externo, bind fora de `127.0.0.1`, modo pago ou
limiar afrouxado ⇒ `blocked`. `pass` continua reservado ao manifesto
limpo do canário externo.

## runKind netns-netem (mesma porteira, teto de veredito)

`runKind: 'netns-netem'` (docs/netns-netem-canary.md, estágios
N1–N4 em 3 namespaces + `tc netem` num único host) passa por este
mesmo validador: custo exatamente zero, perfis/durações exatamente
os pré-registrados, `ledger` idêntico a `metrics.stages` (anti
cherry-picking), hashes de `config`/`ledger`/`metrics` recalculados
das seções amarradas, `corruptedBytes` 0, recuperação de fragmentos
100% em todo estágio, partição N4 observada, `licenseSpdx: null` e
restrições forçadas pelo validador — teto é
`pass-with-restrictions`, nunca `pass`: namespaces num host não
provam hosts/ISP/NAT/jurisdições distintos nem o canário externo
72h, e essa evidência não autoriza gasto, conta, cartão ou deploy.
