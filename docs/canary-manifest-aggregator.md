# Agregador de manifestos das janelas canary (72h acumuladas)

`src/canary-manifest-aggregator.js` + CLI
`scripts/canary-aggregate-manifests.mjs <evidence-manifest-*.json>...`
juntam os manifestos das janelas cloud (`canary-cloud-r0.md`) num
veredito único, sem rede e sem gasto.

## Regras (limiares pré-fixados)
- **Horas = união das sessões** de todos os manifestos: os 2 peers da
  mesma janela não contam dobrado (`sumManifestHours` é exposto só para
  mostrar o dobro que foi evitado). Acumuladas × maior contínua sempre
  lado a lado; claim `72h-accumulated-in-windows-not-continuous` nunca
  vira contínuo.
- **Gaps**: buracos entre segmentos da união (contagem, total e maior),
  incluindo o buraco do drill deliberado no meio da janela.
- **Somados entre janelas**: bytes corrompidos (gate: 0), fragmentos
  enviados/recuperados (gate: 100%), drills de queda e recuperados
  (gate: 100% e ≥1 por janela), admissões não autenticadas (0),
  tráfego (gate: soma ≤500 MB) e custo (gate: R$0 exato, sem cartão,
  sem conta nova).
- **Teto 2 ASN**: topologia cloud declara exatamente 2 ASNs (Actions +
  Render); manifesto declarando 3 reprova neste agregado. Veredito
  máximo `pass-with-restrictions`, e só com ≥72h acumuladas; abaixo
  disso, com gates verdes, `in-progress-below-72h` (não é pass).
- **Fail-closed**: manifesto malformado ou inconsistente (hours/veredito
  que não recomputam das próprias métricas/sessões, sessões sobrepostas,
  soma de sessões >300 min de uma janela) invalida o agregado inteiro —
  nada é descartado em silêncio, exceto duplicata exata (artefato baixado
  2×), contada em `duplicatesIgnored`.
- CLI: exit 0 = pass-with-restrictions ou in-progress; 1 = gate
  reprovado; 2 = manifesto ilegível/inválido ou sem argumentos.
