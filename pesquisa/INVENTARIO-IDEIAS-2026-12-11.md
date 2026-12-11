# Inventário de ideias do Zion — 2026-12-11

Mineração feita contra a `main` em `c6c8fed` (PR #74 mergeado), cruzando
issues, PRs abertos (ready e draft), branches dos PRs, `README.md`, `docs/`
(32 documentos) e `pesquisa/` (auditorias e preservação). Critérios de
viabilidade para a próxima rodada: passo especificado e testável, sem custo,
sem depender de infraestrutura externa, fora de draft/stack de hardening,
não duplicar trabalho já mergeado e impacto real no caminho de produção
descrito no README.

## Issues

- Nenhuma issue aberta no repositório na data da mineração.

## PRs ready (não draft)

| PR | Ideia | Avaliação |
|---|---|---|
| #40 | Leitor paralelo de chunks em vários peers (`fetchChunksParallel`) + cancelamento em `fetchChunk` | **Escolhida.** Especificada, testável em loopback, sem custo, ataca gargalo real (vazão por conexão limitada por assinatura/verificação por frame). Base empilhada antiga (#37, já mergeado) e arquivos de workflow no diff: reimplementada limpa sobre a main atual, sem os workflows. |
| #44 | Docs: tratar o projeto como software real (remove enquadramento de protótipo) | Viável e barata, mas é decisão de posicionamento/documentação, sem ganho funcional. Candidata a rodada de docs separada, com revisão do texto contra os gates de produção do README. |
| #34 | Declarar `pg` como devDependency | Superseded pelo #73 (mergeado). Fechar com comentário. |
| #35 | Rate limiter varre só até o primeiro peer ativo | Superseded de fato: a main já tem varredura limitada rotativa (lotes de 64) em `PeerRateLimiter.allow()`. Fechar com comentário. |
| #36 / #39 | Canonicalização única por frame + fast path ASCII | Superseded pelo #74 (mergeado). Fechar com comentário. |
| #29 / #30 | Admission boundary PostgreSQL (wire + testes de race/quota) | Superfície de segurança grande, sobreposta à stack draft de hardening/admission (#49–#68). Não mergear isolado sem revisar a stack inteira; manter abertos. |
| #2 / #3 / #4 | Dependabot: bumps de actions | Bloqueados pela permissão Workflows do app. Sem ação possível nesta rodada. |
| #42 | (draft) Integration: stack #34–#41 com conflitos resolvidos | Draft de integração antigo; conteúdo em grande parte já mergeado via #73/#74 e esta rodada. Não usar como base. |

## PRs draft / stacks de hardening (intocados)

- #48–#68: stack de hardening (frame deadline, admission, revogação,
  launcher oficial, ClamAV, contabilidade de storage, arquitetura
  descentralizada). São ideias registradas e especificadas, mas empilhadas e
  em draft: exigem revisão da stack inteira, não merge isolado.
- #33: verified PostgreSQL peer-admission boundary (draft, sobrepõe #29/#30
  e a stack acima).

## Lacunas do README/docs (ideias grandes, não um passo testável)

- Rede P2P real (libp2p/Kademlia, bootstrap diverso, NAT traversal):
  depende de infraestrutura e validação externa.
- Ciclo de vida de certificados mTLS (emissão/rotação/revogação) e de
  chaves (rotação, recuperação, compartilhamento): exige desenho e
  decisões de produto antes de código.
- Quotas de SO (CPU/memória/disco/banda) e defesa Sybil/eclipse/DDoS:
  enforcement fora do processo atual; desenho primeiro.
- Cloud UI conectada: preview local; conectar exige backend e decisões de
  produto.
- Sidecar Rust de storage como caminho padrão: hoje opt-in via adapter;
  promover exige validação de deploy, não só código.

## Pesquisa (`pesquisa/`)

- `auditorias/`: auditorias históricas v0.33.x e `AUDIT_CURRENT_ZION.md`
  (gates de produção). Sem item acionável isolado além dos gates acima.
- `preservacao/`: manifestos SHA-256 do bundle v0.33.32. O ZIP de
  preservação (13,8 MB) segue na raiz aguardando push direto; nada deletado.

## Decisão da rodada

Implementar o #40 limpo sobre a main atual (`feat/parallel-chunk-fetcher-clean`),
excluindo os arquivos de workflow, com endurecimentos da revisão crítica:
validação dos limites do serviço (sem deadlock por `NaN`), teto de workers
por peer mantendo retentativa, `signal: null` e socket sem `once/off`
rejeitados antes de registrar a requisição, frames tardios de requisição
cancelada descartados mesmo com `chunkId` divergente e liberação imediata
do buffer de transferência parcial em abort/timeout/fechamento.

Medição honesta: nenhum benchmark de vazão foi executado nesta rodada; o
ganho esperado é qualitativo (paralelismo entre peers), sem número
afirmado. Os testes provam correção (ordem, retentativa, cancelamento,
integridade por SHA-256), não velocidade.

## Alinhamento com a visão consolidada

Na visão do usuário, Zion é a **rede** (HPSI=dados, AEGIS=privacidade,
AURIX=inteligência), sem unificação prematura de arquitetura entre os
projetos. Princípios comuns: verificação em vez de confiança cega,
integridade/proveniência, independência entre execução e validação e
resistência a falhas. Distinção obrigatória entre ideia, arquitetura,
protótipo e capacidade comprovada.

Esta rodada fica no nível de capacidade comprovada por testes para um
componente de rede/armazenamento: o chunk só é aceito após reverificação
do SHA-256 contra o `chunkId` (verificação, não confiança no peer), peer
que falha ou mente é pulado só naquele chunk (resistência a falhas) e o
trabalho em voo é limitado pelos limites do serviço (controle de
capacidade). Não prova recuperação segura contra rollback nem integridade
operacional de ponta a ponta — desafios centrais do Zion que seguem nas
stacks draft de admission/revogação e nos gates do README.
