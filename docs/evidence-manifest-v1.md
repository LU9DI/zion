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
