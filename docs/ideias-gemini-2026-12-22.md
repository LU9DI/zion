# Ideias Gemini — 2026-12-22 (registro, sem promoção)

Fonte: proposta Gemini trazida por Lucas em 2026-12-22. Canary segue 0/72h; HTTP não valida DKG.

## P5 — Matar estado absorvente DKG (prioridade 1)
- Problema: 3/40 mortes flapping; quarentena/backoff/standby/cooldown inertes. Estrutural: ≥14 elegíveis, shares vivos caem 12–13.
- Solução: persistência cifrada do share em disco + validação estrita época + zeroização + fallback determinístico de re-key, não mais timer.
- Risco: troca liveness por superfície comprometimento — registrar.
- Teste/gate: replay exato 3/40 seeds que morrem, exigir 0/40 mortes, 0 share stale aceito, 0 vazamento após troca época.

## Atualização 2026-12-22 — descartados e falsificação
- **Descartados:** varredura de 25 configs de quarentena/backoff, domain diversity, standby e cooldown. Citar explicitamente **epoch checkpointing** como parte do desenho (persistência cifrada + validação de época).
- **Falsificação 2026-12-22:** DKG bateu **0/40 mortes** no modelo reconstruído.
- **Pendente:** confirmar 0 share stale no replay exato das 3 seeds antigas e documentar threat model de share-at-rest antes do soak 72h. Canary segue 0/72h.
