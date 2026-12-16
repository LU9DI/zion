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

## Ciclo 4 — integração v3 ao SocialIdentityDirectory (pré-fixado)

Residual do ciclo 1: v3 não entra no directory (sem persistência, sem
resolver, sem re-export para gossip/transporte). Baseline: registro
dual no directory só via v2 JSON de **7.830 B** no fio.

Limiares pré-fixados:

- Opt-in `allowCompactDual` (default `false`): `registerCompactDual(frame,
  { mlDsaPublicKeyPem })` aceita frame v3 de ≤**3.600 B** (≥54% menor que
  v2 JSON medido no mesmo teste), com a chave ML-DSA pinada pelo chamador
  na primeira vez; directory passa a ser o resolver/persistência dela.
- Persistência fail-closed: registro v3 gravado com frame+chave; reload
  re-verifica as duas assinaturas do frame armazenado; frame ou chave
  adulterados no arquivo = `init()` rejeita 100%. Directory default
  (sem opt-in) rejeita arquivo com v3 e `registerCompactDual`.
- Re-export: `getCompactDualFrame(identityId)` devolve frame
  byte-idêntico ao registrado (para transporte/gossip), `null` para
  v1/v2/desconhecido.
- Anti-downgrade/conflito: v1 após v3 rejeitado
  (`DUAL_SIGNATURE_DOWNGRADE`); v3 com outra chave ML-DSA ou outro
  username para a mesma identidade rejeitado; username tomado
  rejeitado; re-registro idêntico idempotente; upgrade v1→v3 aceito.
  Tamper/stale/chave trocada no frame: 100% rejeitados sem gravar.
- Controle: v1/v2 default intactos (regressão directory+dual verde).

Veredito ciclo 4: **PASS / adotado opt-in**. Frame v3 3.489 B vs v2
7.830 B (−55,4%) registrado no directory, persistido com frame+chave
pinada, reload re-verifica ambas assinaturas, re-export
byte-idêntico; tamper de frame/chave/username no arquivo, stale,
chave trocada, downgrade v1, troca de chave ML-DSA e username tomado:
100% rejeitados sem gravar; upgrade v1→v3 ok; v2 mesma chave não
substitui v3 armazenado. Default rejeita v3 (arquivo e entry point).
Regressão compact+directory+dual+policy 22/22, `check-syntax` OK
(307 arquivos). Residual: persistência v3 guarda frame base64+PEM
(~7,5 KB/perfil, ganho é no fio/re-export, não em disco); quem
registrou v2 primeiro não ganha frame re-exportável sem re-registrar
v3 com as chaves privadas.

## Ciclo 5 — have/want como frame de protocolo (pré-fixado)

Residual do ciclo 3: probe era função do chamador, sem frame no
protocolo. Baseline: duplicado pelo caminho default transfere o
envelope inteiro em base64 (~1,37× os bytes).

Limiares pré-fixados:

- Opt-in `allowHaveWant` no `PeerStorageService` (default `false`):
  frame `HAVE_CHUNK {requestId, chunkId}` (forma exata, ids validados)
  responde `HAVE_CHUNK_RESULT {requestId, chunkId, present}` com
  `present` só via `store.hasVerified` (integridade conferida);
  store sem `hasVerified` responde `present:false` (nunca afirma sem
  verificar). Frame de probe ≤**256 B** JSON.
- Cliente `probePeerHas` + `sendStoreChunkWithHaveWant`: duplicado
  transfere **0 frames de dados** ponta a ponta entre dois serviços;
  wanted envia 100% como hoje; timeout/erro do probe cai para envio
  normal (dedup nunca perde dado).
- Adversarial: default (sem opt-in) rejeita `HAVE_CHUNK` como operação
  não suportada; resultado não solicitado/duplicado/com chunkId
  divergente é descartado sem estado; forma inválida rejeitada;
  pendentes limitados (cap por peer e global, fail-closed).
- Controle: `STORE_CHUNK`/`GET_CHUNK`/`CHUNK_DATA` e
  `sendStoreChunk` default intactos; regressão peer-storage verde.
  Nota de privacidade: probe revela o hash ao peer — só para peer já
  autorizado, por isso opt-in dos dois lados.

Veredito ciclo 5: **PASS / adotado opt-in**. Probe no fio 145 B;
duplicado de 200.033 B transferiu **0 frames de dados** ponta a ponta
entre dois `PeerStorageService`; wanted enviou 100%; peer silencioso
→ timeout → fallback enviou. Default rejeita `HAVE_CHUNK`; store sem
`hasVerified` responde `present:false`; forma inválida rejeitada;
resultado não solicitado/divergente/duplicado descartado sem estado;
pendentes sob os caps existentes de pending gets. Regressão
have/want+dedup 5/5, peer-storage 26/26. Residual: sem rate-limit
específico do probe além dos caps de pendentes (resposta é barata,
mas `hasVerified` lê+hasheia o chunk — flood de probes de chunk
grande custa leitura; mitigação futura: cache de presença ou budget
de bytes de probe por peer); compatibilidade: peer antigo sem opt-in
rejeita o frame e o cliente cai para envio normal via timeout/erro.

## Ciclo 6 — cache de verify dual no directory (pré-fixado)

Residual do ciclo 2: cache/rate/revogação existiam mas nenhum caminho
real os usava; `register()` v2 pagava verify dual completo sempre.
Baseline medido antes do ciclo: re-registro duplicado v2 mediano
**5,74 ms** (verify domina; persistência é pequena).

Limiares pré-fixados:

- Opt-in `dualVerifier` (instância de `DualRegistrationVerifier`) no
  directory: `register(reg, { peerId })` v2 passa por shape→revogação→
  cache→rate→verify; re-registro duplicado mediano ≥**3× mais rápido**
  que o controle sem cache na mesma corrida, com hits registrados.
- Revogação integrada: `directory.revokeMlDsaKeyId(id)` delega ao
  verifier; após revogar, v2 **e** v3 com aquela chave são 100%
  rejeitados mesmo com cache quente/perfil já gravado.
- Rate por peer no caminho real: flood de um peer é rejeitado sem
  verify; peer honesto registra normal. Tamper nunca entra no cache;
  stale rejeitado com cache quente (frescor fora do cache).
- Controle: sem `dualVerifier`, `register` comporta-se como antes
  (regressão directory+dual+cache verde); v1 não passa pelo verifier.

Veredito ciclo 6: **PASS / adotado opt-in**. Re-registro duplicado v2:
controle mediano 7,39 ms → com cache **0,16 ms (46×**, limiar ≥3×;
baseline pré-ciclo 5,74 ms), hits 11/11. Ganho composto: cache de
verify + pular a reescrita do arquivo quando o re-registro é
idempotente e nada muda (durabilidade intacta). Revogação bloqueia
v2 e v3; flood de 10 forjados de um peer: ≥7 rate-limited sem chegar
ao verify, peer honesto registrou; tamper/stale rejeitados com cache
quente; v1 fora do verifier; sem `dualVerifier` comportamento
inalterado. Regressão cache+compact+directory+dual+policy 25/25,
`check-syntax` OK (309 arquivos). Residual: revogação não apaga
perfil já gravado (directory não tem delete) nem persiste entre
restarts (verifier é memória do processo); relógio do verifier deve
ser o mesmo do directory.

## Ciclo 7 — budget de probe have/want por peer (pré-fixado)

Residual do ciclo 5: probe sem rate-limit específico; `hasVerified`
lê+hasheia o chunk inteiro a cada `HAVE_CHUNK`, flood de probes de
chunk grande custa leitura ilimitada. Baseline: 20 probes = 20
leituras+hashes, sem teto.

Limiares pré-fixados:

- Dentro do opt-in `allowHaveWant` (default continua `false`):
  `haveWantProbeByteBudgetPerPeerPerMinute` (default 128 MiB/min,
  mesmo do GET; `0` desliga = controle do ciclo 5). Cobrança antes
  de `hasVerified`: tamanho real via `chunkSize` quando presente,
  piso de 64 KiB (ausente/inválido), `maxChunkBytes` quando o store
  não sabe informar tamanho. Token bucket por peer, refill
  contínuo, relógio para trás não concede, tabela de peers limitada
  fail-closed.
- Flood: 20 probes de chunk de ~200 KB com budget de 3× o chunk ⇒
  `hasVerified` chamado ≤3×, ≥17 respondidos `present:false` sem
  leitura (cliente cai para envio normal, dado nunca perdido);
  peer honesto servido; após 60 s de refill, servido de novo;
  budget `0` serve os 20 (controle). Duplicado dentro do budget
  continua 0 frames de dados.
- Controle: `allowHaveWant:false` rejeita como antes; regressão
  have/want + peer-storage verde.

Veredito ciclo 7: **PASS / adotado no opt-in**. Flood 20 probes de
200.033 B com budget 600.099 B/min: `hasVerified` 3× (baseline 20×),
17 `present:false` sem leitura, cobrado 600.099 B; peer honesto
servido, rollback sem concessão, refill 60 s restaura, budget `0`
serve 20/20 (controle), ausente cobra piso 64 KiB (3 servidos, 4º
rejeitado), default off intacto, duplicado 0 frames de dados.
Regressão probe-budget+have/want 6/6, peer-storage 26/26. Residual:
capacidade do bucket é `max(budget, maxChunkBytes)` (como GET), logo
budget menor que um chunk ainda permite 1 probe de chunk máximo por
minuto; budget é por nodeId autenticado, Sybil de identidades não
é resolvido aqui.

## Ciclo 8 — cache de decisão safety integrado ao ContentSafetyLayer (pré-fixado)

Residual do ciclo 3: `SafetyDecisionCache` existia mas o caminho
real (`ContentSafetyLayer`, usado pelo fair manager) pagava
`inspectContent` completo sempre — zip com interior 21–35 ms/MB.

Limiares pré-fixados:

- Opt-in `decisionCache` no `ContentSafetyLayer` (default `null` =
  comportamento atual): só a **inspeção** é cacheada (função pura
  de conteúdo+opções); blocklist, revogação, política de tipos,
  quarentena e auditoria rodam frescos a cada chamada. Cache que
  lança erro ⇒ fail-closed (reject), config inválida lança na
  construção.
- Re-scan idêntico de zip com interior pelo layer ≥**3× mais
  rápido** (mediana) que layer sem cache na mesma corrida, decisão
  e razões idênticas; hits registrados no cache.
- Frescor de política: conteúdo admitido e cacheado, depois
  incluído na blocklist ⇒ próxima chamada rejeita
  `blocklisted-hash` mesmo com cache quente. Auditoria conta cada
  chamada; quarentena gera novo id a cada chamada (efeitos
  colaterais não são cacheados).
- Controle: layer default sem cache intacto; regressão
  content-safety + fair verde.

Veredito ciclo 8: **PASS / adotado opt-in**. Zip interior 200
entradas pelo layer: sem cache mediano 9,71 ms → com cache 2,29 ms
(**4,2×**, limiar ≥3×), decisão/razões idênticas, hits 30/30,
auditoria 31 registros (fresca); hash incluído na blocklist após
cachear rejeita `blocklisted-hash` na chamada seguinte com hit de
inspeção; quarentena gera novo id; cache que lança ⇒ reject;
default sem cache intacto. Regressão layer-cache 1/1,
content-safety+adversarial+fair+dedup 19/19. Residual: ganho menor
que o cache isolado (6,5×) porque blocklist/cache hasheiam o
conteúdo e quarentena copia o buffer a cada chamada — efeitos
colaterais frescos por desenho; quem não passa `decisionCache`
continua pagando inspeção completa.

## Ciclo 9 — persistência fair/revogação (pré-fixado)

Residuais: revogação dual (ciclo 6) e estado do
`FairResourceManager` (crédito, reserva, contadores de abuso,
reputação) vivem só na memória do processo — restart zera
revogação e perdoa abuso/crédito.

Limiares pré-fixados:

- `DualRegistrationVerifier.exportRevocations()` /
  `restoreRevocations(ids)`: restauração atômica e validada (forma,
  duplicados, cap) — lista inválida não muda nada; restaurada,
  revogação rejeita verify 100% e purga cache.
- `FairResourceManager.exportState()` / `restoreState(state)`:
  usuários (crédito/reserva/uso lógico/reputação/contadores/
  buckets) roundtrip exato em manager novo (quota, classificação,
  snapshot idênticos); restore atômico validado, só em manager
  vazio. Registro de conteúdos/chunks **não** persiste (residual
  declarado: reconstruído por re-registro; crédito/uso lógico
  restaurados continuam valendo para quota/classificação).
- Arquivo opt-in `src/opt-state-store.js`: save/load atômico
  (tmp+rename, 0o600, leitura limitada sem symlink) de
  `{revocations, fair}` com checksum SHA-256 do payload; arquivo
  corrompido/adulterado/schema inválido/oversize ⇒ load lança
  fail-closed sem aplicar estado parcial. Checksum detecta
  corrupção, não autentica — arquivo é dado local do operador,
  nunca aceito de peer (mesma postura do PersistentPeerAbuseGuard).
- Controle: sem save/restore, comportamento atual intacto;
  regressão dual-cache + fair + directory-verify-cache verde.

Veredito ciclo 9: **PASS / adotado opt-in**. Arquivo de estado
1.020 B (1 revogação, 2 usuários fair, crédito 30.720 B): após
restart simulado (instâncias novas), revogação rejeita verify
25/25 mesmo com cache quente pré-restore, snapshots/quota/
classificação/reserva fair idênticos ao pré-restart; arquivo
adulterado (1 byte) e schema inválido ⇒ load lança sem aplicar;
restore inválido (hex, duplicado, crédito negativo) atômico sem
mudança; restore em manager não-vazio rejeitado. Regressão
opt-state 1/1, dual-cache+fair+directory-verify-cache+fair-share
38/38, `check-syntax` OK (313 arquivos). Residual: registro de
conteúdos/chunks do fair não persiste (contents=0 pós-restore,
reconstruído por re-registro; crédito/uso lógico valem); checksum
detecta corrupção, não autentica — arquivo local do operador;
salvar é responsabilidade do chamador (sem autosave nos caminhos
existentes), revogação de perfil já gravado no directory continua
sem delete.

## Ciclo 10 — autosave opt-state com coalescing (pré-fixado)

Residual do ciclo 9: salvar é responsabilidade do chamador; quem
marca estado a cada evento pagaria 1 save atômico (write+fsync+rename)
por evento, ou esquece de salvar e perde revogação/crédito no restart.

Limiares pré-fixados:

- `OptStateAutosaver` opt-in em `src/opt-state-store.js`
  (`{filePath, collect, debounceMs, maxWaitMs, onError}`): sem
  instanciar, nada muda (controle: nenhum arquivo, save manual igual).
  `markDirty()` só agenda; debounce com teto `maxWaitMs` desde o
  primeiro dirty; timer `unref`; escrita serializada — mark durante
  escrita gera no máximo 1 escrita seguinte com o estado mais novo.
- Rajada de 100 `markDirty()` ⇒ **1 escrita** (baseline manual:
  100 saves), arquivo final = último `collect()`; `flush()` limpo
  ⇒ 0 escritas extras; timer dispara sozinho após o debounce;
  `close()` grava o pendente e `markDirty()` depois lança.
- Erro de `collect`/payload inválido: `flush()` rejeita, arquivo
  anterior intacto (ou ausente), dirty permanece para retry e
  `stats.lastError` registra; corrigido o `collect`, retry grava.
  Erro no caminho do timer não derruba o processo: vai para
  `onError`/`lastError` e mantém dirty.

## Ciclo 11 — registro fair persistente (pré-fixado)

Residual do ciclo 9: registro de conteúdos/chunks do fair não
persiste (`contents=0` pós-restore) — restart esquece dedup
anti-farm, réplicas creditadas e commitment de auditoria, embora
crédito/uso lógico restaurados continuem valendo (risco de crédito
duplo por re-réplica e de re-cobrança lógica por re-registro).

Limiares pré-fixados:

- `exportState()` schema 2: usuários (com lista de conteúdos),
  conteúdos (owners, chunkHashes, unique/logical, normalizedHash,
  targetReplicas, réplicas creditadas, commitment), chunks
  (hash→bytes) e `storedBytes`. `restoreState()` aceita schema 1
  (legado ciclo 9, registro vazio) e 2; `opt-state-store` aceita
  fair schema 1|2. Restore atômico validado cruzado: contentId =
  hash dos chunkHashes, uniqueBytes/storedBytes conferem com os
  chunks, owners/réplicas referenciam usuários existentes, réplica
  não é owner e crédito = uniqueBytes, normalizedHash único,
  commitment geometricamente consistente com os tamanhos de chunk;
  qualquer inconsistência ⇒ lança sem aplicar nada.
- Pós-restart (instâncias novas via arquivo opt-state): snapshot
  idêntico (users/contents/chunks/storedBytes/reserved), re-registro
  do mesmo conteúdo pelo mesmo owner ⇒ duplicado com 0 B lógicos e
  0 B armazenados novos, variante com padding ⇒ near-duplicate 0 B,
  réplica já creditada ⇒ 0 crédito novo (sem crédito duplo),
  `auditReplica` com dado correto passa com o commitment restaurado
  e com dado errado revoga o crédito.
- Controle: schema 1 restaura como no ciclo 9 (contents=0);
  regressão fair + opt-state verde; default sem persistência intacto.

## Ciclo 12 — perfil revogado: política delete opt-in (pré-fixado)

Residual dos ciclos 6/9: revogar a chave ML-DSA impede
re-registro, mas o perfil já gravado no directory continua sendo
servido (`getById`/`list`) para sempre — sem delete.

Limiares pré-fixados:

- Opção `revokedProfilePolicy: 'keep' | 'delete'` no
  `SocialIdentityDirectory`, default `'keep'` = comportamento atual
  (controle: perfil revogado continua servido, re-registro rejeitado).
  Valor inválido lança na construção; sem `dualVerifier`,
  `revokeMlDsaKeyId` continua lançando síncrono como hoje.
- Com `'delete'`: `revokeMlDsaKeyId` valida e revoga síncrono
  (fail-closed imediato) e retorna Promise do purge: remove todos
  os perfis v2/v3 com aquela chave, libera o username, persiste
  atômico com rollback de memória se a gravação falhar (a revogação
  em si permanece — fail-closed). Retorno `{deletedProfiles}`.
  Pós-purge: `getById`/`getByUsername`/`list` sem o perfil, arquivo
  sem o perfil (restart não ressuscita), username reutilizável por
  identidade nova, chave revogada continua sem re-registrar.
- Restart com revogações já restauradas no verifier (ciclo 9) +
  política `'delete'`: `init()` purga e persiste os perfis cuja
  chave já está revogada antes de servir; com `'keep'`, servem.
- Regressão directory-verify-cache + dual-policy + compact-dual
  verde; v1 sem chave ML-DSA nunca é atingido pelo purge.

Veredito ciclo 10: **PASS / adotado opt-in**. Rajada de 100 marks ⇒
1 escrita (coalesced=99; baseline manual 100 saves), arquivo final =
último estado (100 revogações), `flush()` limpo 0 escritas extras,
mark durante escrita ⇒ exatamente 1 follow-up com o estado mais novo
(102), timer de 15 ms grava sozinho, erro de `collect` no timer vai
para `onError`/`lastError` sem derrubar e mantém dirty, arquivo
anterior intacto, retry grava; `close()` grava pendente e mark
posterior lança; controle sem autosaver não cria arquivo. Regressão
autosave+opt-state 2/2, fair+directory-verify-cache 12/12,
`check-syntax` OK (314 arquivos). Residual: autosaver não é ligado
automaticamente a nenhum caminho existente (quem adota chama
`markDirty`); crash entre mark e debounce perde só a janela do
debounce (teto `maxWaitMs`), por desenho.

Veredito ciclo 11: **PASS / adotado opt-in**. Schema 2 via arquivo
opt-state de 2.730 B (2 conteúdos, 2 chunks, stored 104.448 B):
snapshot pós-restart idêntico ao pré (antes contents=0), re-registro
mesmo owner duplicado 0 B lógicos/0 B armazenados, variante padding
near-duplicate 0 B, réplica já creditada 0 crédito novo (sem crédito
duplo), `auditReplica` com dado correto passa com commitment
restaurado e com dado errado revoga o crédito integral. 9 adulterações
(storedBytes, tamanho de chunk, owner desconhecido, uniqueBytes,
crédito de réplica, logicalUsed zerado, credit zerado, commitment
inconsistente, chunk fantasma) ⇒ restore lança sem aplicar nada.
Schema 1 legado restaura usuários com registro vazio (controle ciclo
9). Regressão registry+opt-state+autosave 3/3, fair+fair-share+
safety-layer-cache 34/34, `check-syntax` OK (315 arquivos). Residual:
arquivo cresce com o registro (teto opt-state 16 MiB continua
fail-closed); `targetReplicas` fora de 0..1.000.000 exporta mas não
restaura; quem não salva continua sem persistência.

Veredito ciclo 12: **PASS / adotado opt-in**. Default `keep`
(controle): perfil revogado continua servido, re-registro rejeitado,
`deletedProfiles=0`. Com `delete`: purge de 1 perfil v2 de memória e
disco (`getById`/`getByUsername`/`list` sem ele, arquivo sem o
username), username reutilizado por identidade nova, chave revogada
segue sem re-registrar, segundo revoke idempotente (0), perfil v1
intocado. Restart: directory `delete` com revogações restauradas no
verifier purga no `init()` antes de servir (1 perfil, arquivo limpo);
`keep` com a mesma revogação continua servindo. Política inválida
lança na construção; sem verifier, revoke continua lançando síncrono.
Regressão revoked-delete 1/1, directory verify-cache+dual-policy+
compact-dual+identity+identity-dual 22/22, `check-syntax` OK.
Residual: `revokeMlDsaKeyId` agora retorna Promise (validação e
revogação síncronas; quem não aguardar pode tentar reusar o username
antes do purge terminar); purge apaga o perfil local, não propaga
delete para peers/gossip; revogação em si continua dependendo de
persistir via opt-state (ciclo 9) para sobreviver a restart.
