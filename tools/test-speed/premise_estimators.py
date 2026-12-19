"""Estimadores baratos das premissas estruturais — prototipo, stdlib apenas.

Objetivo: medir lambda / eviction / delecao verificada em smoke+curta,
antes de queimar janela longa. Todos retornam limite superior de confianca,
nao ponto otimista: e o limite superior que entra no modelo de exposicao.
"""
import math


def rule_of_three_upper(n_trials: int, confidence: float = 0.95) -> float:
    """0 eventos em n tentativas -> limite superior aprox. da taxa.
    Ex.: 0 residuos em 100 sondas => <= ~3,0% (95%). Nao e 0%."""
    if n_trials <= 0:
        return 1.0                      # NODATA: pior caso, nunca 0
    return -math.log(1 - confidence) / n_trials


def trials_needed(target_upper: float, confidence: float = 0.95) -> int:
    """Sondas sem evento necessarias p/ limitar taxa a target_upper."""
    if target_upper <= 0:
        raise ValueError("target_upper deve ser > 0")
    return math.ceil(-math.log(1 - confidence) / target_upper)


def lambda_upper(events: int, peer_hours: float, z: float = 1.645) -> float:
    """Limite superior aprox. (95% unilateral) da taxa de falha/churn
    lambda [eventos/peer-hora], aprox. normal de Poisson; 0 eventos usa
    regra de tres. Sem exposicao medida (peer_hours<=0) -> inf (NODATA)."""
    if peer_hours <= 0:
        return math.inf
    if events == 0:
        return 2.996 / peer_hours
    rate = events / peer_hours
    return rate + z * math.sqrt(events) / peer_hours


def peer_hours_needed(target_lambda: float) -> float:
    """Peer-horas sem evento p/ provar lambda <= target (95%)."""
    if target_lambda <= 0:
        raise ValueError("target_lambda deve ser > 0")
    return 2.996 / target_lambda


def wilson_upper(successes_bad: int, n: int, z: float = 1.96) -> float:
    """Limite superior Wilson p/ proporcao de falhas (eviction/delecao)."""
    if n <= 0:
        return 1.0
    p = successes_bad / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return min(1.0, centre + half)


if __name__ == "__main__":
    print("Sondas sem residuo p/ limitar taxa residual (95%):")
    for t in (0.05, 0.02, 0.01, 0.005, 0.001):
        print(f"  <= {t:.1%}: {trials_needed(t)} sondas")
    print("Peer-horas sem evento p/ limitar lambda (95%):")
    for lam in (0.1, 0.05, 0.01, 0.005):
        print(f"  lambda <= {lam}/peer-h: {peer_hours_needed(lam):.0f} peer-h")
