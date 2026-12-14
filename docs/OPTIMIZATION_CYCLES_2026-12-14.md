# Ciclos de otimização PQ / safety / dedup — 14/12/2026

Base: `8007af9`. Defaults clássicos (v1) e dual v2 JSON intactos como
controle em todos os ciclos; tudo novo é opt-in, fail-closed, sem claim
além da medição. Limiar de cada ciclo é commitado **antes** de rodar.

## Ciclo 1 — registro dual compacto binário v3 (pré-fixado)

Baseline medido nesta máquina (Node 24, antes do ciclo): registro dual
v2 JSON = **7.830 B** (`mlDsaPublicKeyPem` 2.726 chars +
`mlDsaProof` base64 4.412 chars dominam); verify dual médio
**5,56 ms** (50×).

Alvo do relatório de otimização (≤2.500 B) é **impossível sem rebaixar
segurança**: a assinatura ML-DSA-65 sozinha tem 3.309 B binários
(>2.500). Trocar para ML-DSA-44 seria downgrade de nível, rejeitado
como "otimização". Limiar honesto pré-fixado:

- Frame binário opt-in v3, sem SPKI PEM repetida (chave ML-DSA
  referenciada por `mlDsaKeyId`, resolvida de fonte pinada pelo
  chamador), sem base64/JSON: assinaturas e chaves clássicas cruas.
- Tamanho ≤ **3.600 B** e redução ≥ **54%** vs 7.830 B.
- Roundtrip válido 25/25; tamper em payload/assinatura, troca de
  chave ML-DSA resolvida, resolver ausente/errado, frame truncado/
  com trailing, registro v1/v2 JSON: **100% rejeitados**.
- Controle: v1 e v2 criam/verificam como antes (regressão existente
  verde); nenhum default muda.

Veredito: **PASS / adotado opt-in** (`src/social-identity-compact-dual.js`).
Medido: v2 JSON 7.830 B → v3 **3.489 B (−55,4%)**, roundtrip 25/25,
tamper (username/keyId/ambas assinaturas), troca de chave resolvida,
resolver ausente, truncado/trailing, stale e v1/v2-como-v3: 100%
rejeitados. Regressão: compact 2/2, directory v1 10/10, dual+policy
7/7, `check-syntax` OK. Alvo ≤2.500 B **rejeitado** (assinatura
ML-DSA-65 = 3.309 B; só com downgrade de parâmetro). Residual: v3
exige resolver pinado (diretório já guarda a chave 1×); integração ao
`SocialIdentityDirectory`/transporte não feita neste ciclo.

## Ciclo 2 — pré-checagem barata + cache de verify + rate (pré-fixado)

Baseline medido antes do ciclo: verify dual válido médio **5,56 ms**;
rejeição de shape inválido (chaves válidas, `mlDsaProof` gigante)
**0,717 ms/rejeição** — hoje o parse da SPKI ML-DSA + hash do keyId
acontecem antes do check de tamanho da prova, então flood de lixo
bem-formado paga parse caro. Sem cache: re-verify do mesmo registro
paga 5,56 ms sempre. Sem rate-limit neste caminho.

Limiares pré-fixados:

- Shape/rate antes de parse/verify: rejeição de shape inválido
  ≤ **10% do baseline** (≤0,072 ms/rej, mesma máquina, média de
  ≥1.000); semântica idêntica (válidos 25/25, inválidos 100%
  rejeitados, mesmo `false` indistinguível).
- Cache opt-in de verify positivo por hash do registro: 2ª
  verificação ≥ **10× mais rápida** que a 1ª (mediana); só positivo
  entra; tamper nunca entra (hash muda → miss → rejeitado);
  frescor (`createdAt`) re-checado a cada chamada, fora do cache.
- Revogação invalida: após `revokeMlDsaKeyId`, 25/25 rejeitados
  mesmo com cache quente; TTL expira entrada.
- Rate-limit por peer antes do verify: após burst, flood 100%
  rejeitado sem executar verify (misses do cache não sobem).
- Controle: v1/v2 default sem cache comportam-se como antes.

Veredito: **PASS / adotado** (pré-checagem na rota dual existente,
semântica idêntica; cache/rate opt-in em `src/dual-verify-cache.js`).
Medido: shape inválido 0,717 → **0,052 ms/rej (7,2% do baseline,
limiar ≤10%)**; verify válido mediano 2,66 ms na mesma corrida;
cache 1ª 7,57 ms → mediana cacheada 0,025 ms (**298×**, limiar
≥10×), hits 50/50; tamper 5/5 rejeitado sem entrar no cache; stale
rejeitado com cache quente; pós-revogação 25/25 rejeitados e cache
purgado; flood 30 forjados bem-formados: só burst=3 chegou ao
verify, 27 rate-limited, peer honesto intacto. Regressão dual+
policy+compact 9/9. Residual: cache é local ao processo e opt-in —
quem chama verify direto continua pagando verify completo; rate só
vale com `peerId` fornecido pelo chamador.

## Ciclo 3 — have/want dedup antes de transferir + custo safety (pré-fixado)

Baseline: dedup só no destino — `sendStoreChunk` sempre envia o
envelope inteiro (base64, ~1,37× os bytes) e o destino compara
`existing.equals(envelope)` depois que os bytes já viajaram.
Safety sem número de custo publicado; medido antes do ciclo
(mediana, esta máquina): texto 1 MB **0,11 ms/MB**, binário
**0,03–0,04 ms/MB**, zip 200×5 KB sem interior **0,15 ms/MB**,
**com interior 21–35 ms/MB** (caminho caro: 200 entradas
inspecionadas). Re-scan do mesmo conteúdo paga tudo de novo.

Limiares pré-fixados:

- Have/want opt-in antes de enviar: duplicado transfere **0 frames
  de dados** (≤1% dos bytes do envelope); peer sem o chunk recebe
  100% como hoje; erro na sondagem have/want cai para envio normal
  (dedup nunca perde dado); `hasVerified` no store responde só com
  integridade conferida (ausente/corrompido = false).
- Cache opt-in de decisão safety por hash do conteúdo + opções:
  re-scan idêntico ≥ **5× mais rápido** (mediana) que scan frio do
  zip com interior; findings idênticos; conteúdo ou opções
  diferentes = miss (sem servir decisão de outro contexto).
- Bench reproduzível `scripts/bench-content-safety.js` publica
  ms/MB mediano/p95 por formato.
- Controle: `sendStoreChunk` e `inspectContent` default intactos;
  regressão peer-storage + content-safety verde.

Veredito: **PASS / adotado opt-in**. Medido: envelope 200.033 B —
duplicado **0 B no fio** vs 266.744 B (base64) no envio normal;
wanted envia 100%; erro de probe cai para envio; `hasVerified`
ausente/corrompido-mesmo-tamanho = false, íntegro = true. Safety:
zip interior frio mediano 25,7 ms (25,9 ms/MB) → cacheado 3,12 ms
(**8,2×**, limiar ≥5×), findings idênticos, opções/conteúdo
diferentes = miss. Bench: texto 0,12, binário 0,06, zip 0,55, zip
interior 12,2, zip interior cacheado 1,35 ms/MB (medianas; p95
ruidoso nesta máquina). Regressão peer-storage+content-safety+
interior 32/32. Residual: have/want é probe fornecido pelo
chamador (sem novo tipo de frame no protocolo/validator neste
ciclo; só para peer autorizado — revela o hash); cache safety é
local ao processo.
