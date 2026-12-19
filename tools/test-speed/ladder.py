"""Escada de validacao Zion — prototipo local, stdlib apenas.

Principios inegociaveis:
- Triagem (smoke/curta) NUNCA aprova gate nem conta hora do canary 72h.
- NODATA (None / ausencia) nunca e PASS: e NO_GO.
- corrupted > 0 aborta e invalida a janela inteira (0h creditadas).
- 72h so acumula se pior caso de exposicao < 1,0% E premissas medidas.
- Janela abortada credita 0h (sem credito parcial; ver README).
- Regra Lucas 2026-12-19: triagem/smoke credita 0h SEMPRE (protege o
  contador de 72h). Nenhum estagio de triagem soma horas, em nenhuma
  combinacao de veredito/duracao/gate; so o agregador de janela valida
  (aggregate_credited_hours) soma, e so janela canary completa valida
  com gate estrutural aberto. Hora gravada em ledger/cache de triagem
  e ignorada pelo agregador, nunca somada.
"""
from dataclasses import dataclass, field
from enum import Enum

EXPOSURE_CEILING_PCT = 1.0          # teto pre-fixado
SMOKE_MIN, SHORT_MIN, WINDOW_MIN = 5, 45, 295
CANARY_TARGET_H = 72.0
CAP_MB = 500
MIN_ASNS = 2                        # teto atual: pass-with-restrictions

# Estagios de triagem: diagnostico puro, credito 0h sempre (2026-12-19).
# "rehearsal" = janela de 295 min de ensaio com gate fechado: tambem 0h.
TRIAGE_STAGES = frozenset({"preflight", "smoke", "short", "rehearsal"})
CREDITABLE_STAGE = "canary_window"  # unico estagio que pode creditar


class Verdict(Enum):
    GO = "GO"                # pode avancar ao proximo estagio
    NO_GO = "NO_GO"          # nao avancar; corrigir e repetir este estagio
    ABORT = "ABORT"          # parar ja dentro da janela e liberar runner
    BLOCKED = "BLOCKED"      # gate estrutural fechado (ex.: pior caso >= teto)


@dataclass
class Metrics:
    corrupted: int | None = None
    nodata_checkpoints: int | None = None     # checkpoints sem dado
    peers_alive: int | None = None
    asns: int | None = None
    hub_ok: bool | None = None
    drill_write_read_ok: bool | None = None
    drill_delete_verified: bool | None = None
    used_mb: float | None = None
    worst_case_exposure_pct: float | None = None
    premises_measured: bool | None = None     # lambda/eviction/delecao medidos
    minutes_elapsed: float = 0.0
    consecutive_nodata: int = 0
    consecutive_hub_down_min: float = 0.0
    delete_failures: int = 0
    reasons: list = field(default_factory=list)


def _nodata(m: Metrics, fields) -> list:
    return [f for f in fields if getattr(m, f) is None]


def early_stop(m: Metrics) -> tuple[Verdict, list]:
    """Avaliado a cada checkpoint (sugerido: 5 min) dentro de qualquer janela."""
    r = []
    if m.corrupted is None:
        r.append("NODATA: corrupted desconhecido -> nao confiar na janela")
        return Verdict.ABORT, r
    if m.corrupted > 0:
        r.append(f"corrupted={m.corrupted} > 0: integridade quebrada, janela invalida")
        return Verdict.ABORT, r
    if m.consecutive_nodata >= 3:
        r.append("3 checkpoints consecutivos sem dado (NODATA nunca e PASS)")
        return Verdict.ABORT, r
    if m.consecutive_hub_down_min >= 15:
        r.append("hub fora ha >=15 min: drill impossivel, liberar runner")
        return Verdict.ABORT, r
    if m.delete_failures >= 3:
        r.append("delecao verificada falhou 3x: drill impossivel nesta janela")
        return Verdict.ABORT, r
    if m.used_mb is not None and m.used_mb >= 0.95 * CAP_MB:
        r.append(f"uso {m.used_mb:.0f}MB >= 95% do cap {CAP_MB}MB")
        return Verdict.ABORT, r
    if m.asns is not None and m.asns < MIN_ASNS and m.minutes_elapsed >= 15:
        r.append(f"ASNs={m.asns} < {MIN_ASNS} apos 15 min: diversidade insuficiente")
        return Verdict.ABORT, r
    return Verdict.GO, r


def evaluate_smoke(m: Metrics) -> tuple[Verdict, list]:
    """Estagio 1 — 5 min. So valida peers/hub/drill minimo. Nao conta hora."""
    v, r = early_stop(m)
    if v is Verdict.ABORT:
        return v, r
    missing = _nodata(m, ["peers_alive", "asns", "hub_ok",
                           "drill_write_read_ok", "drill_delete_verified"])
    if missing:
        return Verdict.NO_GO, [f"NODATA em {missing}"]
    if not m.hub_ok:
        return Verdict.NO_GO, ["hub nao respondeu no smoke"]
    if m.peers_alive < 2 or m.asns < MIN_ASNS:
        return Verdict.NO_GO, [f"peers={m.peers_alive} asns={m.asns} abaixo do minimo"]
    if not (m.drill_write_read_ok and m.drill_delete_verified):
        return Verdict.NO_GO, ["drill write/read/delete nao fechou no smoke"]
    return Verdict.GO, ["smoke ok -> janela curta (triagem, 0h de canary)"]


def evaluate_short(m: Metrics, *, delete_probes: int | None = None,
                   delete_residuals: int | None = None,
                   eviction_probes: int | None = None) -> tuple[Verdict, list]:
    """Estagio 2 — ~45 min. Mede premissas barato. Nao conta hora, nao aprova gate."""
    v, r = evaluate_smoke(m)
    if v is not Verdict.GO:
        return v, r
    if delete_probes is None or delete_residuals is None or eviction_probes is None:
        return Verdict.NO_GO, ["NODATA: sondas de delecao/eviction ausentes"]
    if delete_probes < 30 or eviction_probes < 30:
        return Verdict.NO_GO, [f"amostra pequena: delete={delete_probes} "
                                f"eviction={eviction_probes} (min 30 cada)"]
    if delete_residuals > 0:
        return Verdict.NO_GO, [f"{delete_residuals} residuos apos delecao verificada"]
    return Verdict.GO, ["curta ok -> elegivel a janela de 295 min (ainda triagem)"]


def canary_72h_gate(m: Metrics) -> tuple[Verdict, list]:
    """Gate estrutural do acumulado 72h. Independente de triagem ter passado."""
    if m.worst_case_exposure_pct is None or m.premises_measured is None:
        return Verdict.BLOCKED, ["NODATA: pior caso/premissas desconhecidos"]
    r = []
    if m.worst_case_exposure_pct >= EXPOSURE_CEILING_PCT:
        r.append(f"pior caso {m.worst_case_exposure_pct}% >= teto "
                 f"{EXPOSURE_CEILING_PCT}%: 72h travado")
    if not m.premises_measured:
        r.append("premissas estruturais nao medidas: 72h travado")
    if r:
        return Verdict.BLOCKED, r
    return Verdict.GO, ["gate estrutural aberto: janelas validas podem acumular"]


def credited_hours(stage: str, verdict: Verdict, minutes: float,
                   gate: Verdict) -> float:
    """So janela completa de canary, com gate aberto e sem abort, credita.

    Triagem (TRIAGE_STAGES) e qualquer estagio desconhecido: 0h sempre,
    mesmo com veredito GO, duracao longa e gate aberto (regra 2026-12-19).
    """
    if stage in TRIAGE_STAGES or stage != CREDITABLE_STAGE:
        return 0.0
    if verdict is not Verdict.GO or gate is not Verdict.GO:
        return 0.0
    if minutes < WINDOW_MIN:      # janela incompleta nao credita parcial
        return 0.0
    return WINDOW_MIN / 60.0


def aggregate_credited_hours(entries, gate: Verdict) -> float:
    """Unico somador de horas do contador 72h.

    entries: iteravel de dicts {stage, verdict (Verdict ou str), minutes}.
    Recalcula do bruto via credited_hours: campo credited_hours gravado
    na entrada (ledger/cache) e IGNORADO — triagem com hora inflada
    gravada soma 0, e janela valida soma o recalculado, nao o gravado.
    Gate estrutural fechado (BLOCKED) => total 0, sempre.
    """
    total = 0.0
    for e in entries:
        verdict = e.get("verdict")
        if isinstance(verdict, str):
            try:
                verdict = Verdict(verdict)
            except ValueError:
                continue            # veredito desconhecido: 0h, fail-closed
        minutes = e.get("minutes")
        if not isinstance(minutes, (int, float)) or isinstance(minutes, bool):
            continue                # NODATA de duracao: 0h, nunca PASS
        total += credited_hours(e.get("stage"), verdict, minutes, gate)
    return total
