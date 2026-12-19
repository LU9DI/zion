"""Cache/reuso seguro entre janelas — prototipo local, stdlib apenas.

Cacheavel (deterministico): dependencias, artefato buildado, fixtures sinteticas.
NUNCA cacheavel: veredito, horas, liveness de peer, prova de delecao, resultado
de drill. Restaurar cache nao e evidencia de nada; so economiza setup.
Invalida ao mudar qualquer entrada da chave. Hash divergente = fail-closed
(rebuild), nunca PASS.
"""
import hashlib
import json

from ladder import TRIAGE_STAGES

CACHEABLE = {"deps", "built_artifact", "synthetic_fixtures", "manifest_template"}
NEVER_CACHE = {"verdict", "credited_hours", "peer_liveness",
               "deletion_proof", "drill_result", "exposure_measurement"}


def cache_key(*, commit: str, config: dict, thresholds: dict,
              model_params: dict, premise_dataset_version: str,
              runner_env: str) -> str:
    """Chave cobre tudo que muda significado do teste, nao so o codigo."""
    payload = json.dumps({
        "commit": commit, "config": config, "thresholds": thresholds,
        "model_params": model_params,
        "premise_dataset_version": premise_dataset_version,
        "runner_env": runner_env,
    }, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def validate_restore(manifest: dict, *, expected_key: str,
                     actual_sha256: dict, max_age_days: float = 7.0) -> tuple[bool, list]:
    r = []
    if manifest.get("cache_key") != expected_key:
        r.append("cache_key diverge (commit/config/limiar/modelo mudou): miss")
    if manifest.get("age_days", 1e9) > max_age_days:
        r.append(f"cache velho demais (>{max_age_days}d): miss")
    for name, sha in manifest.get("artifacts", {}).items():
        if name in NEVER_CACHE:
            r.append(f"'{name}' nunca pode vir de cache")
        elif name not in CACHEABLE:
            r.append(f"'{name}' fora da allowlist de cache")
        elif actual_sha256.get(name) != sha:
            r.append(f"hash de '{name}' diverge: fail-closed, rebuild")
    if not manifest.get("artifacts"):
        r.append("manifesto vazio/NODATA: miss")
    return (not r), r


def window_ledger_entry(*, window_id: str, stage: str, started_utc: str,
                        ended_utc: str | None, verdict: str,
                        abort_reason: str | None, cache_key_: str,
                        artifact_hashes: dict, raw_metrics_ref: str) -> dict:
    """Ledger append-only por janela. Agregador recalcula do bruto;
    total cacheado no ledger nunca e fonte de verdade."""
    return {
        "window_id": window_id, "stage": stage,
        "started_utc": started_utc, "ended_utc": ended_utc,
        "verdict": verdict, "abort_reason": abort_reason,
        "cache_key": cache_key_, "artifact_hashes": artifact_hashes,
        "raw_metrics_ref": raw_metrics_ref,
        # Triagem: 0h gravado e definitivo (regra 2026-12-19), agregador
        # nunca soma. Canary: None, preenchido so pelo agregador, do bruto.
        "credited_hours": 0.0 if stage in TRIAGE_STAGES else None,
    }
