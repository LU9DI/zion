# Ideias Gemini — 2026-12-22 (registro, sem promoção)

Fonte: proposta Gemini trazida por Lucas em 2026-12-22. Canary segue 0/72h; HTTP não valida DKG.

## P5 — Matar estado absorvente DKG (prioridade 1)
- Problema: 3/40 mortes flapping; quarentena/backoff/standby/cooldown inertes. Estrutural: ≥14 elegíveis, shares vivos caem 12–13.
- Solução: persistência cifrada do share em disco + validação estrita época + zeroização + fallback determinístico de re-key, não mais timer.
- Risco: troca liveness por superfície comprometimento — registrar.
- Teste/gate: replay exato 3/40 seeds que morrem, exigir 0/40 mortes, 0 share stale aceito, 0 vazamento após troca época.
