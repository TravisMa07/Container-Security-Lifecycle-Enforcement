import unittest

from scripts.p7_supply_metrics import score


def sample():
    return {
        'valid': 'allow', 'hardened-control': 'allow',
        'unsigned': 'deny', 'wrong-subject': 'deny', 'expired': 'deny',
        'revoked': 'deny', 'privileged': 'deny',
    }


class SupplyMetricsTest(unittest.TestCase):
    def test_signed_cases_are_scored_against_frozen_truth(self):
        assert score(sample()) == {'expected_allow': 2, 'expected_deny': 5, 'false_allow': 0, 'false_deny': 0}
        rows = dict(sample(), valid='deny', unsigned='allow')
        assert score(rows) == {'expected_allow': 2, 'expected_deny': 5, 'false_allow': 1, 'false_deny': 1}


    def test_unobserved_or_unclassified_admissions_cannot_pass(self):
        rows = sample()
        del rows['wrong-subject']
        with self.assertRaises(ValueError):
            score(rows)
        with self.assertRaises(ValueError):
            score(dict(sample(), expired='connection failure'))
