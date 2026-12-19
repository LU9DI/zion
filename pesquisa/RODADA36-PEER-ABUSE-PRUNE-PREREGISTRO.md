# Rodada 36 — poda da tabela em memória do PeerAbuseGuard (pré-registro)

Data: 2026-12-19. Base local: 13acb38 (cópia round34, sem push).

## Gargalo
FairShare/robustez: `PersistentPeerAbuseGuard` já reclama entradas de dia
anterior sem reserva viva, mas `PeerAbuseGuard` (em memória) nunca poda
`peers`. Com `maxPeers` identidades distintas num dia (Sybil/padding),
pares legítimos novos são rejeitados (`peer-capacity-or-identity-limit`)
para sempre, mesmo dias depois — lockout permanente, não só limite diário.

## Intervenção proposta
Espelhar a semântica persistente: ao admitir identidade nova com a tabela
cheia, podar só entradas com `day < diaAtual && active === 0`. Nada de
podar entrada do dia corrente, com reserva ativa, ou sob rollback de
relógio (`day < state.day` mantém). Poda só no caminho de tabela cheia
(sem custo O(n) por reserva normal).

## Limiar fixado ANTES de medir/corrigir (aprova só se todos)
1. `maxPeers=3`, 3 identidades liquidadas no dia 5; no dia 6, par novo
   legítimo admitido (1/1). Baseline esperado: rejeitado.
2. Mesmo dia, tabela cheia: par novo continua rejeitado (0 evicções do
   dia corrente).
3. Reserva ativa cruzando a meia-noite não é podada: tabela cheia +
   ativo de dia anterior => par novo rejeitado; após liquidar, admitido.
4. Rollback de relógio não poda nem reseta quota do dia registrado.
5. Suíte direcionada `test/fair-share-policy.test.js` inteira verde.

Sem claim de canary 72h, WAN externo, nem witness default.

## Resultado (2026-12-19)
Baseline medido antes da correção: dia 6 e dia 30, par novo rejeitado
(`peer-capacity-or-identity-limit`) — lockout permanente confirmado.
Após poda: critérios 1–4 aprovados nos 2 testes novos; suíte direcionada
25/25 verde. Veredito: APROVADO vs limiar pré-registrado (local).
