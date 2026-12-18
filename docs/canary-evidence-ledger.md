# Canário 72h: ledger de evidência horária (gate de integridade)

Ciclo seguinte ao validador de config/métricas (`external-canary-72h`):
antes de avaliar agregados, a evidência precisa ser completa e não
selecionável. `src/canary-evidence-ledger.js`, limiares pré-fixados:
exatamente 72 registros horários (0..71, únicos, em ordem, sem lacuna),
custo acumulado não-decrescente e ≤ cap (cap ≤ US$ 60), disponibilidade
em janela móvel de 6h ≥ 0,99 (gatilho de kill), zero admissões não
autenticadas em qualquer hora, hora sem tentativas = evidência ausente.
Fail-closed, sem lançar, nada contrata/gasta/expõe. Agregado bom com
janela de 6h ruim reprova (teste dedicado). Não autoriza o canário;
a decisão de contratar segue do operador.
