from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest

from app import attestation as attest


class PredicateBoundaries(unittest.TestCase):
    def setUp(self):
        self.digest = 'sha256:' + '1' * 64
        self.subject = '127.0.0.1:15120/demo@' + self.digest
        self.key = 'sha256:' + '2' * 64
        self.policy_hash = 'sha256:' + '3' * 64
        self.id = 'eba5b206-8df8-4aa7-b1af-40f2391701c0'
        self.policy = SimpleNamespace(policy_id='release', policy_version='1', policy_hash=self.policy_hash,
            allowed_registries=['127.0.0.1:15120'], scanner_version='0.76.2',
            scan_max_age_seconds=30, db_max_age_seconds=60, exceptions=[])
        self.trust = SimpleNamespace(active_assessment_id=self.id, policy_hash=self.policy_hash,
                                     signer_identity=self.key, max_age_seconds=10)
        self.now = datetime(2026, 11, 19, 12, 0, 1, tzinfo=timezone.utc)
        self.pred = dict(schema_version='1', predicate_type=attest.TYPE, decision='allow',
                         subject_image_digest=self.digest, assessment_id=self.id, policy_id='release',
                         policy_version='1', policy_hash=self.policy_hash, signer_identity=self.key,
                         scanner_version='0.76.2', scan_result_hash=self.digest,
                         scan_timestamp='2026-11-19T11:59:50Z', scanner_db_updated_at='2026-11-19T11:59:40Z',
                         issued_at='2026-11-19T12:00:00Z', timestamp='2026-11-19T12:00:00Z',
                         expires_at='2026-11-19T12:00:10Z', reason_codes=['POLICY_SATISFIED'],
                         evidence_ids=[self.digest, self.key, self.policy_hash, 'sha256:' + '4'*64])

    def check(self, **updates):
        return attest.validate_predicate(self.pred | updates, self.subject, self.policy, self.trust, self.now)

    def test_valid(self):
        self.assertEqual(self.check(), self.pred)

    def test_binding_and_shape_faults(self):
        for field, val in [('schema_version','2'), ('predicate_type', 'https://wrong'), ('decision','deny'),
                           ('subject_image_digest', self.key), ('assessment_id', 'old'),
                           ('policy_hash', self.key), ('signer_identity', self.digest), ('extra', True),
                           ('policy_version','old'), ('scanner_version','other'), ('reason_codes', []),
                           ('evidence_ids', []), ('reason_codes',['SCAN_UNAVAILABLE'])]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check(**{field: val})

    def test_time_boundaries(self):
        for update in [dict(expires_at='2026-11-19T12:00:01Z'), dict(expires_at='2026-11-19T12:00:11Z'),
                       dict(timestamp='2026-11-19T11:59:59Z'), dict(scan_timestamp='2026-11-19T12:00:02Z'),
                       dict(scan_timestamp='2026-11-19T11:59:39Z'), dict(scanner_db_updated_at='2026-11-19T11:59:05Z'),
                       dict(scanner_db_updated_at='2026-11-19T11:59:51Z')]:
            with self.subTest(update=update), self.assertRaises(ValueError):
                self.check(**update)

    def test_verifier_selects_exactly_one_active_outer_subject(self):
        import base64
        import json

        def envelope(pred, name=None):
            subject, digest = self.subject.rsplit('@sha256:', 1)
            statement = {'_type': 'https://in-toto.io/Statement/v0.1', 'predicateType': attest.TYPE,
                         'predicate': pred, 'subject': [{'name': name or subject, 'digest': {'sha256': digest}}]}
            return json.dumps({'payloadType':'application/vnd.in-toto+json',
                               'payload': base64.b64encode(json.dumps(statement).encode()).decode()}).encode()
        current = envelope(self.pred)
        old = envelope(self.pred | {'assessment_id':'old'})
        def select(raw):
            return attest._select_verified(raw, self.subject, self.policy, self.trust, self.now)
        self.assertEqual(select(old + b'\n' + current), self.pred)
        self.assertEqual(select(current + b'\n' + old), self.pred)
        for invalid in [current + b'\n' + current, old, envelope(self.pred, name='different')]:
            with self.assertRaises(ValueError):
                select(invalid)

    def test_exception_expiry_caps_approval(self):
        self.policy.exceptions = [SimpleNamespace(exception_id='ticket', image_digest=self.digest,
            policy_version='1', expires_at='2026-11-19T12:00:06Z')]
        update = {'evidence_ids': self.pred['evidence_ids'] + ['exception:ticket'],
                  'reason_codes': ['EXCEPTION_APPLIED', 'POLICY_SATISFIED']}
        with self.assertRaises(ValueError):
            self.check(**update)
        self.check(**update, expires_at='2026-11-19T12:00:06Z')
        self.policy.exceptions[0].image_digest = self.key
        with self.assertRaises(ValueError):
            self.check(**update, expires_at='2026-11-19T12:00:06Z')

    def test_one_time_assessment_across_key_alias_and_uuid_spellings(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            key = directory / 'signer.key'
            key.touch(mode=0o600)
            alias = directory / 'alias'
            alias.symlink_to(key)
            attest._reserve(key, self.id)
            with self.assertRaises(FileExistsError):
                attest._reserve(alias, self.id.replace('-', ''))

    def test_deny_and_review_cannot_publish(self):
        from contextlib import contextmanager
        from unittest.mock import MagicMock, patch

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            key = work / 'key'
            key.touch(mode=0o600)
            command = MagicMock(return_value=b'public')
            @contextmanager
            def tool(public):
                yield work, command
            with patch.object(attest, '_context', return_value=(self.policy, self.trust, b'public')), \
                    patch.object(attest, '_cosign', tool), patch.object(attest, 'evaluate_image') as evaluate:
                for decision in ['deny', 'review_required']:
                    from uuid import uuid4
                    self.trust.active_assessment_id = uuid4().hex
                    evaluate.return_value = {'decision': decision}
                    with self.assertRaisesRegex(ValueError, 'fresh authorized'):
                        attest.issue(self.subject, 'policy', 'db', 'trust', key)
                self.assertEqual([call.args[0] for call in command.call_args_list], ['key identity'] * 2)
