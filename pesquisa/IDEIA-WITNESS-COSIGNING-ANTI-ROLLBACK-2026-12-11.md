# Ideia: witness cosigning (C2SP tlog-witness) contra rollback/split-view

Registrado em 2026-12-11 por diretriz do usuário: pesquisar ideias novas sem
abrir mão dos objetivos. Subordinada ao objetivo do Zion — rede
descentralizada segura (admissão por vouchers, anti-rollback, integridade).
Isto é pesquisa, não decisão de design nem código de produção.

## Ideia

Adotar o modelo de *witness cosigning* das especificações C2SP
(`tlog-witness`, `tlog-checkpoint`, `tlog-cosignature`, `signed-note`,
usado por Sigsum e pela rede de witnesses de transparency logs) para os
checkpoints de estado que hoje dependem de marcador local volátil
(ex.: estado de admissão/revogação e consumo de vouchers):

- O nó publica um checkpoint assinado (tamanho + raiz Merkle do log de
  eventos de admissão/revogação).
- Witnesses independentes — no Zion, peers escolhidos pela política do
  cliente (k-de-n), não um serviço central — só coassinam após verificar
  uma prova de consistência (RFC 6962) a partir do último checkpoint que
  lembram, e persistem o novo checkpoint atomicamente antes de responder.
- O cliente só aceita checkpoint com quórum de coassinaturas; rollback ou
  split-view passa a exigir que o quórum coassine duas histórias
  inconsistentes. Timestamps das coassinaturas permitem rejeitar
  checkpoint velho (staleness).

## Por que encaixa (e limites)

- Ataca diretamente o risco registrado de rollback/restore e do marcador
  COMMIT volátil, sem introduzir autoridade central: a confiança é a
  política k-de-n do cliente sobre peers-witness.
- O Zion já tem primitivas de witness/âncora de recuperação
  (`src/witness-temp-recovery.js`, `src/notification-recovery-anchor-*`);
  a lacuna seria formato interoperável + prova de consistência, não o
  conceito.
- Limites honestos: witness verifica consistência, não completude (o log
  pode omitir eventos); exige witnesses realmente independentes e
  disponíveis; não resolve Sybil na admissão (vouchers continuam sendo a
  barreira) nem substitui revogação ao vivo.
- Próximo passo testável, se aprovado: protótipo em `pesquisa/` de
  checkpoint + prova de consistência + coassinatura Ed25519 entre dois
  processos loopback, com teste de recusa de fork/rollback. Sem tocar
  runtime até decisão explícita.

## Fontes

- Transparency-log witnesses (C2SP, Sigsum, Witness Network) — modelo,
  status das specs e garantias/limites:
  https://www.witnesses.now/prior-art/transparency-witnesses/
- Roadmap de hardening com witnessing externo de raiz contra
  split-view/truncamento (contexto comparável):
  https://github.com/alexasplund/cribl-hash-chain/blob/HEAD/docs/archive/hardening-roadmap.md
