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

    def test_profile_requires_the_selected_project_network(self):
        from scripts.p4_compose import validate_service
        network = 'csle-p7-0123456789ab'
        info = {'Image': 'locked', 'State': {'Running': True},
                'NetworkSettings': {'Ports': {'5000/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '15120'}]},
                                    'Networks': {network: {'IPAddress': '172.30.0.2'}}}}
        self.assertEqual(validate_service(info, 'locked', 5000, 15120, network=network), '172.30.0.2')
        with self.assertRaises(ValueError):
            validate_service(info, 'locked', 5000, 15120)
