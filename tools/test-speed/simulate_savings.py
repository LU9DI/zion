"""Economia ESTIMADA (cenario, nao medicao). Stdlib apenas.

Baseline: cada tentativa queima a janela cheia de 295 min, mesmo fadada.
Escada: smoke 5 -> curta 45 -> janela 295, com parada cedo dentro da janela.
Parametros de deteccao sao HIPOTESES rotuladas; trocar pelos valores reais
assim que houver historico de janelas.
"""
import math

WINDOW, SMOKE, SHORT = 295, 5, 45
CRON_H = 5.0


def expected_minutes(p_fail: float, detect_smoke: float, detect_short: float,
                     early_abort_min: float = 30.0) -> dict:
    """Minutos de runner esperados por tentativa.

    p_fail: fracao de tentativas fadadas a falhar.
    detect_*: fracao das fadadas que cada estagio barra antes da janela.
    Fadadas que escapam abortam em early_abort_min (checkpoint), nao 295.
    """
    baseline = WINDOW  # sempre queima tudo
    p_pass_smoke = 1 - p_fail * detect_smoke
    p_reach_window = 1 - p_fail * (detect_smoke + (1 - detect_smoke) * detect_short)
    p_fail_in_window = p_fail * (1 - detect_smoke) * (1 - detect_short)
    ladder = (SMOKE + SHORT * p_pass_smoke
              + WINDOW * (p_reach_window - p_fail_in_window)
              + early_abort_min * p_fail_in_window)
    return {"baseline": baseline, "ladder": ladder,
            "saving_pct": 100 * (1 - ladder / baseline)}


if __name__ == "__main__":
    print("ESTIMATIVA por cenario (hipoteses, nao medido):")
    print(f"{'p_falha':>8} {'det_smoke':>10} {'det_curta':>10} "
          f"{'baseline':>9} {'escada':>8} {'economia':>9}")
    for p_fail, ds, dc in [(0.3, 0.5, 0.7), (0.5, 0.5, 0.7),
                           (0.5, 0.7, 0.8), (0.8, 0.7, 0.8),
                           (0.2, 0.5, 0.7), (0.0, 0.5, 0.7)]:
        e = expected_minutes(p_fail, ds, dc)
        print(f"{p_fail:>8.0%} {ds:>10.0%} {dc:>10.0%} "
              f"{e['baseline']:>9.0f} {e['ladder']:>8.0f} {e['saving_pct']:>8.1f}%")
    n = math.ceil(72 * 60 / WINDOW)
    print(f"\n72h validas = min. {n} janelas cheias de {WINDOW} min "
          f"({n * WINDOW / 60:.1f}h de runner) se TODAS validas;")
    print(f"cron {CRON_H:.0f}h sequencial => >= {n * CRON_H:.0f}h de relogio "
          f"no melhor caso, sem nenhuma janela invalida.")
    print("Cada janela fadada barrada no smoke economiza ~290 min de runner")
    print("e ~5h de relogio de fila do cron; barrada na curta, ~245 min.")
