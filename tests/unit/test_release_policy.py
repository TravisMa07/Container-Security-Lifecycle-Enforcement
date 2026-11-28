"""Policy identity, strict boundaries, and independently scoped exception oracles."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from app.release_policy import ReleasePolicy, load_policy


DEFAULT = Path(__file__).resolve().parents[2] / 'policy/release-policy.json'
DIGEST = 'sha256:' + '1' * 64
FINDING = 'sha256:' + '2' * 64


class ReleasePolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = json.loads(DEFAULT.read_text())
        self.exception = dict(exception_id='EX-15', image_digest=DIGEST, finding_id=FINDING,
                              policy_version='1', owner='team-a', approver='team-b',
                              justification='Scoped lab evaluation', expires_at='2027-01-01T12:00:00Z')

    def test_default_and_canonical_hash(self):
        loaded = load_policy(DEFAULT)
        self.assertEqual(loaded.allowed_registries, ['127.0.0.1:15120'])
        self.assertEqual(set(loaded.blocked_severities), {'HIGH', 'CRITICAL'})
        self.assertEqual(loaded.scan_max_age_seconds, 86400)
        self.assertEqual(loaded.db_max_age_seconds, 86400)
        raw = json.dumps(self.policy, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode()
        self.assertEqual(loaded.policy_hash, 'sha256:' + hashlib.sha256(raw).hexdigest())
        self.assertEqual(ReleasePolicy.model_validate(dict(reversed(self.policy.items()))).policy_hash, loaded.policy_hash)

    def test_exception_is_part_of_policy_identity(self):
        data = dict(self.policy, exceptions=[self.exception])
        first = ReleasePolicy.model_validate(data)
        data['exceptions'] = [dict(self.exception, justification='Updated basis')]
        second = ReleasePolicy.model_validate(data)
        self.assertNotEqual(first.policy_hash, second.policy_hash)
        self.assertEqual(first.exceptions[0].finding_id, FINDING)

    def test_strict_shapes_and_boundaries(self):
        for field, value in [('schema_version', 1), ('scan_max_age_seconds', False),
                             ('db_max_age_seconds', 0), ('scan_max_age_seconds', -1),
                             ('allowed_registries', []), ('blocked_severities', ['TYPO']),
                             ('blocked_severities', ['HIGH', 'HIGH']), ('unrecognized', True)]:
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                ReleasePolicy.model_validate(dict(self.policy, **{field: value}))

    def test_exact_loopback_registry_authority(self):
        for registry in ['registry.example:5000', '*.localhost:5000', '127.0.0.1:5000/',
                         'localhost', 'localhost:0', 'localhost:65536', 'user@localhost:5000',
                         'localhost:5000?query', 'localhost:05000', 'http://localhost:5000']:
            with self.subTest(registry=registry), self.assertRaises(ValueError):
                ReleasePolicy.model_validate(dict(self.policy, allowed_registries=[registry]))

    def test_exception_identity_and_scope(self):
        for changes in [{'owner': 'TEAM-B '}, {'policy_version': '2'}, {'image_digest': 'latest'},
                        {'finding_id': '*'}, {'justification': '  '}, {'expires_at': '2027-01-01'},
                        {'extra': False}]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                ReleasePolicy.model_validate(dict(self.policy, exceptions=[dict(self.exception, **changes)]))
        for second in [dict(self.exception, exception_id='EX-16'),
                       dict(self.exception, finding_id='sha256:' + '3' * 64)]:
            with self.subTest(second=second), self.assertRaises(ValueError):
                ReleasePolicy.model_validate(dict(self.policy, exceptions=[self.exception, second]))

    def test_duplicate_keys_and_oversized_policy_rejected_on_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'policy.json'
            for raw in ['{"policy_id":"shadow",' + DEFAULT.read_text().lstrip()[1:],
                        ' ' * (1024 * 1024) + DEFAULT.read_text()]:
                path.write_text(raw)
                with self.assertRaises(ValueError):
                    load_policy(path)
