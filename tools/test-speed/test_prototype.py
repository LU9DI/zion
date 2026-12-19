import math
import unittest

from cache_manifest import cache_key, validate_restore, window_ledger_entry
from ladder import (TRIAGE_STAGES, Metrics, Verdict,
                    aggregate_credited_hours, canary_72h_gate,
                    credited_hours, early_stop, evaluate_short,
                    evaluate_smoke)
from premise_estimators import (lambda_upper, peer_hours_needed,
                                rule_of_three_upper, trials_needed,
                                wilson_upper)
from simulate_savings import expected_minutes

OK = dict(corrupted=0, peers_alive=5, asns=2, hub_ok=True,
          drill_write_read_ok=True, drill_delete_verified=True, used_mb=10)


class TestLadder(unittest.TestCase):
    def test_smoke_ok_is_triage_only(self):
        v, _ = evaluate_smoke(Metrics(**OK))
        self.assertIs(v, Verdict.GO)
        self.assertEqual(credited_hours("smoke", v, 5, Verdict.GO), 0.0)

    def test_nodata_never_pass(self):
        v, _ = evaluate_smoke(Metrics(corrupted=0))  # resto None
        self.assertIs(v, Verdict.NO_GO)
        v, _ = early_stop(Metrics(corrupted=None))
        self.assertIs(v, Verdict.ABORT)

    def test_corrupted_aborts_and_zero_credit(self):
        m = Metrics(**{**OK, "corrupted": 1})
        v, _ = early_stop(m)
        self.assertIs(v, Verdict.ABORT)
        self.assertEqual(
            credited_hours("canary_window", Verdict.ABORT, 295, Verdict.GO), 0.0)

    def test_gate_blocked_by_current_numbers(self):
        # Pior caso atual 5,75% vs teto 1,0%; premissas nao medidas.
        m = Metrics(worst_case_exposure_pct=5.75, premises_measured=False)
        v, r = canary_72h_gate(m)
        self.assertIs(v, Verdict.BLOCKED)
        self.assertEqual(len(r), 2)

    def test_short_needs_sample_and_no_residuals(self):
        m = Metrics(**OK)
        self.assertIs(evaluate_short(m, delete_probes=10, delete_residuals=0,
                                     eviction_probes=50)[0], Verdict.NO_GO)
        self.assertIs(evaluate_short(m, delete_probes=50, delete_residuals=1,
                                     eviction_probes=50)[0], Verdict.NO_GO)
        v, _ = evaluate_short(m, delete_probes=50, delete_residuals=0,
                              eviction_probes=50)
        self.assertIs(v, Verdict.GO)
        self.assertEqual(credited_hours("short", v, 45, Verdict.GO), 0.0)

    def test_full_window_credits_only_with_gate_open(self):
        self.assertAlmostEqual(
            credited_hours("canary_window", Verdict.GO, 295, Verdict.GO), 295 / 60)
        self.assertEqual(
            credited_hours("canary_window", Verdict.GO, 295, Verdict.BLOCKED), 0.0)
        self.assertEqual(
            credited_hours("canary_window", Verdict.GO, 200, Verdict.GO), 0.0)


class TestTriageNeverCredits(unittest.TestCase):
    """Regra Lucas 2026-12-19: triagem/smoke credita 0h sempre."""

    def test_every_triage_stage_zero_in_every_combination(self):
        for stage in sorted(TRIAGE_STAGES) + ["desconhecido", "", None]:
            for verdict in Verdict:
                for minutes in (0, 5, 45, 295, 10_000):
                    for gate in Verdict:
                        self.assertEqual(
                            credited_hours(stage, verdict, minutes, gate), 0.0,
                            f"{stage}/{verdict}/{minutes}/{gate}")

    def test_aggregator_ignores_inflated_triage_hours(self):
        entries = [
            {"stage": "smoke", "verdict": "GO", "minutes": 5,
             "credited_hours": 72.0},          # inflado: ignorado
            {"stage": "short", "verdict": Verdict.GO, "minutes": 45,
             "credited_hours": 10.0},
            {"stage": "rehearsal", "verdict": "GO", "minutes": 295,
             "credited_hours": 295 / 60},
            {"stage": "preflight", "verdict": "GO", "minutes": 2},
        ]
        self.assertEqual(aggregate_credited_hours(entries, Verdict.GO), 0.0)

    def test_aggregator_sums_only_valid_window_recomputed(self):
        entries = [
            {"stage": "smoke", "verdict": "GO", "minutes": 5,
             "credited_hours": 99.0},
            {"stage": "canary_window", "verdict": "GO", "minutes": 295,
             "credited_hours": 99.0},          # soma recalculado, nao 99
            {"stage": "canary_window", "verdict": "ABORT", "minutes": 295},
            {"stage": "canary_window", "verdict": "GO", "minutes": 200},
            {"stage": "canary_window", "verdict": "GO", "minutes": None},
            {"stage": "canary_window", "verdict": "???", "minutes": 295},
        ]
        self.assertAlmostEqual(
            aggregate_credited_hours(entries, Verdict.GO), 295 / 60)
        # Gate estrutural BLOCKED: nem janela valida soma; contador fica 0.
        self.assertEqual(
            aggregate_credited_hours(entries, Verdict.BLOCKED), 0.0)

    def test_ledger_triage_hours_zero_canary_pending(self):
        base = dict(window_id="w1", started_utc="2026-12-19T00:00:00Z",
                    ended_utc=None, verdict="GO", abort_reason=None,
                    cache_key_="k", artifact_hashes={},
                    raw_metrics_ref="raw/w1.json")
        for stage in sorted(TRIAGE_STAGES):
            e = window_ledger_entry(stage=stage, **base)
            self.assertEqual(e["credited_hours"], 0.0, stage)
        e = window_ledger_entry(stage="canary_window", **base)
        self.assertIsNone(e["credited_hours"])  # so o agregador preenche


class TestCache(unittest.TestCase):
    def _key(self, **kw):
        base = dict(commit="abc", config={}, thresholds={"t": 1.0},
                    model_params={}, premise_dataset_version="v1",
                    runner_env="ubuntu")
        return cache_key(**{**base, **kw})

    def test_threshold_change_invalidates(self):
        self.assertNotEqual(self._key(), self._key(thresholds={"t": 0.5}))

    def test_restore_fail_closed(self):
        k = self._key()
        man = {"cache_key": k, "age_days": 1,
               "artifacts": {"deps": "aa", "verdict": "bb"}}
        ok, r = validate_restore(man, expected_key=k,
                                 actual_sha256={"deps": "aa", "verdict": "bb"})
        self.assertFalse(ok)  # veredito nunca vem de cache
        man2 = {"cache_key": k, "age_days": 1, "artifacts": {"deps": "aa"}}
        self.assertTrue(validate_restore(
            man2, expected_key=k, actual_sha256={"deps": "aa"})[0])
        self.assertFalse(validate_restore(
            man2, expected_key=k, actual_sha256={"deps": "ZZ"})[0])


class TestEstimators(unittest.TestCase):
    def test_rule_of_three(self):
        self.assertAlmostEqual(rule_of_three_upper(100), 0.03, places=3)
        self.assertEqual(rule_of_three_upper(0), 1.0)  # NODATA = pior caso
        self.assertEqual(trials_needed(0.01), 300)

    def test_lambda(self):
        self.assertEqual(lambda_upper(0, 0), math.inf)
        self.assertAlmostEqual(peer_hours_needed(0.01), 299.6, places=1)
        self.assertGreater(lambda_upper(0, 100), 0.02)

    def test_wilson(self):
        self.assertEqual(wilson_upper(0, 0), 1.0)
        self.assertLess(wilson_upper(0, 300), 0.02)


class TestSavings(unittest.TestCase):
    def test_ladder_saves_when_failures_exist_costs_when_none(self):
        self.assertGreater(expected_minutes(0.5, 0.5, 0.7)["saving_pct"], 0)
        # Sem falha nenhuma, triagem e overhead puro: honesto registrar.
        self.assertLess(expected_minutes(0.0, 0.5, 0.7)["saving_pct"], 0)


if __name__ == "__main__":
    unittest.main()
