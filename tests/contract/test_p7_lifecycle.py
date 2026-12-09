"""Independent oracle for controlled P7 rollout, restart and replay cases."""
from datetime import datetime, timedelta, timezone
import unittest

from scripts.p7_lifecycle_metrics import score_stages, score_restart


class LifecycleOracle(unittest.TestCase):
    def stages(self):
        rows = []
        cases = [
            ('initial', 'open', 'running', 'running'),
            ('retained', 'open', 'configured_not_running', 'configured_not_running'),
            ('replaced', 'verified_in_scope', 'historical_observed', 'no_current_reference'),
            ('reintroduced', 'regressed', 'running', 'running'),
        ]
        for name, remediation, exposure, periodic in cases:
            rows.append(dict(stage=name, remediation=remediation, exposure=exposure, periodic=periodic,
                             assessment_id=name, regression_of='replaced' if name == 'reintroduced' else None))
        return rows

    def test_incorrect_closure_and_regression_remain_in_denominator(self):
        rows = self.stages()
        scored = score_stages(rows)
        self.assertEqual((scored['support'], scored['false_closures'], scored['correct_remediation']), (4, 0, 4))
        self.assertTrue(scored['regression_linked'])
        rows[1]['remediation'] = 'verified_in_scope'
        rows[-1]['regression_of'] = 'some-other-assessment'
        scored = score_stages(rows)
        self.assertEqual((scored['support'], scored['false_closures'], scored['correct_remediation']), (4, 1, 3))
        self.assertFalse(scored['regression_linked'])

    def test_missing_stage_prevents_score(self):
        with self.assertRaises(ValueError):
            score_stages(self.stages()[1:])

    def test_gap_spans_missed_job_and_measures_recovery(self):
        base = datetime(2026, 1, 1, tzinfo=timezone.utc)
        times = {key: (base + timedelta(seconds=n)).isoformat() for key, n in {
            'gap_start': 0, 'stopped': 1, 'before_create': 2, 'confirmed_gone': 8,
            'restart': 10, 'gap_end': 11, 'converged': 12}.items()}
        result = score_restart(times)
        self.assertEqual((result['gap_seconds'], result['downtime_seconds'], result['recovery_seconds']), (11, 9, 2))
        times['gap_start'] = times['confirmed_gone']
        with self.assertRaises(ValueError):
            score_restart(times)
