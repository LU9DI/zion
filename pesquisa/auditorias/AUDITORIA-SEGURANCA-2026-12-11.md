# Auditoria de segurança do Zion — fechamento 2026-12-11

Base: `main` em `f8a7345` (PR #76 mergeado). Suíte local nessa base:
`npm run check` ok (208 arquivos); `npm test` = 683 testes, 681 pass,
0 fail, 2 skipped (Postgres real e sidecar Rust sem env). Cargo indisponível
na VM; Rust não alterado nesta rodada.

## Falhas demonstradas e corrigidas

Mergeadas no PR #76 (`fix(security): bind session identity, authorize before
replay admission, bound frame assembly and social HTTP binding`), cada uma
com teste de regressão que falhava antes:

1. **Sessão genesis sem vínculo de identidade** — um peer admitido por
   voucher podia enviar frames de aplicação assinados por identidades Sybil
   novas, nunca admitidas, pelo socket autenticado, contornando admissão,
   quota por emissor e o tier autenticado (bucket novo por identidade).
   Correção: sessão vinculada à identidade do handshake; frame de outra
   identidade fecha o socket.
2. **Replay-cache consumido antes da autorização** — handshakes rejeitados
   e frames pré-handshake ocupavam o cache limitado fail-closed (100 mil),
   permitindo a identidades desconhecidas negar serviço a peers legítimos.
   Correção: admissão no replay-cache só após a decisão de autorização;
   falha do backend de admissão devolve o token do tier.
3. **Slowloris de frame** — o timeout ocioso do socket reseta a cada byte;
   gotejar 1 byte por vez segurava slot e buffers indefinidamente.
   Correção: deadline absoluto de montagem por frame
   (`frameAssemblyTimeoutMs`, padrão 15 s).
4. **Social HTTP em texto claro remoto** — `SocialMessageNode` aceitava
   bind remoto sem opt-in, expondo tokens bearer/sessão; diretório de
   perfis sem rate limit; timeouts de header/request nos padrões frouxos
   do Node. Correção espelhando as APIs de inatividade.

## Fila seguinte já em andamento (não duplicar)

O PR #77 (aberto, branch `fix/audit-2026-12-11-witness-revocation`) carrega
a fila M1–M5/B3–B9 desta auditoria: re-checagem de revogação em sessão ativa,
limites pré-auth do witness, anti-griefing de challenge social, loopback só
por literal IP, fair-share por peer no storage, tetos do fetch paralelo,
leituras de arquivo limitadas, schema fechado de MANIFEST, snapshot/restore
do ReplayGuard e vetores de conformidade. Não mergeado até este fechamento;
revisar e mergear é o próximo passo de segurança, não reimplementar.

## Pontos examinados sem falha demonstrada nesta rodada

- **Admissão/vouchers**: vouchers Ed25519 com expiração (máx. 30 dias),
  vínculo subject/issuer derivado da chave, emissor confiável, consumo
  único (`issuer:nonce`), quota por emissor e threshold de emissores
  distintos. Auto-voucher só conta se o subject já é emissor confiável.
- **Headroom/capacidade**: a checagem de `storageHeadroomRatio` e quotas
  roda dentro da fila serializada do `PeerAdmissionController` (atômica
  neste processo); multi-processo exige store transacional — limitação
  documentada, com o caminho PostgreSQL nos PRs #29/#30 e na stack draft.
- **Store contornando vouchers**: `PeerStorageService` não autoriza por si;
  depende do transporte. No modo official, frame de aplicação só é
  despachado após handshake admitido e agora vinculado à identidade. No
  modo legacy (loopback, sem handshake) qualquer identidade assinada é
  aceita se `trustedPeerIds` for nulo — risco teórico de configuração,
  mitigado por bind não-loopback exigir allowlist + mTLS; decisão de
  política registrada, sem mudança de protocolo.
- **Rollback/restore**: checkpoint de auditoria de inventário nunca é
  confiado (prefixo re-hasheado na retomada); recibo de store só após
  read-back verificado; `LocalFirstStore` preserva forks como conflito
  explícito em vez de rollback silencioso. Anti-rollback distribuído
  continua gate aberto do README (witness/âncora), não falha nova.
- **Marcador COMMIT volátil**: não há marcador de commit em arquivo no
  caminho de storage; o COMMIT relevante é o transacional do PostgreSQL,
  com `ZION_ADMISSION_COMMIT_OUTCOME_UNKNOWN` tratado como fail-closed.
- **Overrides sensíveis**: nenhum bypass por variável de ambiente
  (allow/disable/skip/insecure) em `src/`; `allowRemoteBinding` é opt-in
  explícito e documentado como exigindo ingress TLS confiável;
  `rejectUnauthorized: true` e TLS ≥ 1.2 no transporte.
- **Dependências**: runtime Node sem dependências; único devDependency é
  `pg` ^8.23.1. Rust: `sha2` e `libc` com versões exatas fixadas.
  `npm audit` bloqueado pela política de registry da VM (403), sem
  resultado — não afirmar ausência de vulnerabilidade por essa via.
- **Dependabot**: PRs #2/#3/#4 (bumps de actions) seguem bloqueados pela
  permissão Workflows do app do GitHub; sem ação possível nesta rodada.
  Alertas de segurança do GitHub não são acessíveis pelas ferramentas do
  conector disponíveis.

## Riscos teóricos / decisões de protocolo (registrar, não implementar aqui)

- Revogação de peer da allowlist de bootstrap exige reconfigurar/reiniciar
  (a de admitidos por controlador é a fila M1 do PR #77).
- Cache de replay e tier por identidade têm tetos fail-closed que um
  atacante distribuído pode saturar; trade-off documentado no
  `docs/THREAT_MODEL.md`, com monitoramento como mitigação operacional.
- Ciclo de vida de certificados mTLS, Sybil/eclipse/DDoS globais e quotas
  de SO seguem gates de produção do README/SECURITY.md.

## Implementação seguinte executada

Benchmark loopback sequencial × paralelo do leitor de chunks (item aberto
do inventário de ideias): `pesquisa/benchmarks/parallel-chunk-fetch-loopback.mjs`
e resultados em `pesquisa/benchmarks/RESULTADOS-2026-12-11.md`. Resumo:
CPU-bound no mesmo processo; paralelo só ganha com chunks de 1 MiB
(1,42× em c4), sem ganho provado em 256 KiB.
