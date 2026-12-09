"""Independent offline negative controls for the public P7 replay."""
from copy import deepcopy
import hashlib
import unittest

from scripts.p7_verify_demo import check_admission, check_capture, check_replay, check_timings, public_shape

HASH = hashlib.sha256(b'server dry run').hexdigest()
STAMP = '2026-12-09T07:17:41.123456Z'


def admission():
    return {'decision': 'deny', 'diagnostic': 'P5 reject: signature', 'observed_at': STAMP,
            'seconds_including_convergence': 0.12, 'response_sha256': HASH}


def capture():
    def group(n, periodic):
        return {'support': n, 'periodic_captured': periodic, 'periodic_capture_proportion': periodic/n,
                'watch_captured': n, 'watch_capture_proportion': 1.0}
    return {'groups': {'ephemeral': group(3, 0), 'retained': group(1, 1)},
            'first_observation_delays': [{'role': 'ephemeral', 'watch_delay_seconds': 0.4,
                                         'periodic_delay_seconds': None} for _ in range(3)]
            + [{'role': 'retained', 'watch_delay_seconds': 0.3, 'periodic_delay_seconds': 3.1}]}


class PublicReplay(unittest.TestCase):
    def test_denial_requires_case_specific_diagnostic(self):
        check_admission('unsigned', admission())
        for changes in ({'diagnostic': 'P5 reject: privileged'}, {'decision': 'allow'},
                        {'response_sha256': 'not-a-hash'}, {'seconds_including_convergence': -0.3}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                check_admission('unsigned', dict(admission(), **changes))

    def test_capture_support_agrees_with_all_measured_delays(self):
        sample = capture()
        check_capture(sample)
        for change in (lambda s: s['groups']['ephemeral'].update(support=5),
                       lambda s: s['groups']['ephemeral'].update(periodic_capture_proportion=1),
                       lambda s: s['first_observation_delays'].pop(),
                       lambda s: s['first_observation_delays'][0].update(periodic_delay_seconds=0.2)):
            broken = deepcopy(sample)
            change(broken)
            with self.assertRaises(ValueError):
                check_capture(broken)

    def test_event_replay_requires_nonempty_stable_tables(self):
        sample = {'replay_event_id': 'sha256:' + HASH, 'event_count_before': 3, 'event_count_after': 3,
                  'observation_count_before': 5, 'observation_count_after': 5}
        check_replay(sample)
        for changes in ({'event_count_after': 4}, {'event_count_before': 0, 'event_count_after': 0},
                        {'observation_count_after': 4}):
            with self.assertRaises(ValueError):
                check_replay(dict(sample, **changes))

    def test_wall_times_and_measured_durations_must_agree(self):
        with self.assertRaises(ValueError):
            check_timings({'supply': {'started_at': STAMP, 'finished_at': STAMP, 'elapsed_seconds': 32.5}})

    def test_private_paths_and_raw_credential_fields_cannot_enter_public_projection(self):
        for bad in [{'trust_path': '/tmp/test'}, {'innocent': '/Users/demo/key'},
                    {'raw_object': {}}, {'unexpected': ['-----BEGIN PRIVATE KEY-----']},
                    {'argv': ['.local/keys/demo.key']}]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                public_shape(bad)
