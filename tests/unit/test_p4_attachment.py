"""P4 transport requires exact signed subject and evidence predicate."""
import base64
import json
import unittest

from scripts.p4_attachment import TYPE, check_statement


class AttachmentTests(unittest.TestCase):
    def setUp(self):
        self.digest = 'a' * 64
        self.repository = '127.0.0.1:15121/000000000000/us-east-1/csle-p4/demo'
        self.image = self.repository + '@sha256:' + self.digest
        self.predicate = {'scan_id': 'sha256:' + 'b' * 64}
        self.statement = {'_type': 'https://in-toto.io/Statement/v0.1',
                          'subject': [{'name': self.repository, 'digest': {'sha256': self.digest}}],
                          'predicateType': TYPE, 'predicate': self.predicate}

    def raw(self, statement, payload_type='application/vnd.in-toto+json'):
        return json.dumps({'payloadType': payload_type,
                           'payload': base64.b64encode(json.dumps(statement).encode()).decode()}).encode()

    def test_exact_statement(self):
        self.assertEqual(check_statement(self.raw(self.statement), self.image, self.predicate), self.statement)

    def test_conflicting_subject_or_predicate(self):
        for key, bad in (('predicateType', 'other'), ('predicate', {'decision': 'allow'}),
                         ('subject', []), ('subject', self.statement['subject'] * 2),
                         ('subject', [{'name': self.repository, 'digest': {'sha256': 'c' * 64}}]),
                         ('subject', [{'name': 'unrelated/repository', 'digest': {'sha256': self.digest}}]),
                         ('_type', 'other')):
            with self.subTest(field=key), self.assertRaises(ValueError):
                check_statement(self.raw(dict(self.statement, **{key: bad})), self.image, self.predicate)

    def test_wrong_envelope_media_type(self):
        with self.assertRaises(ValueError):
            check_statement(self.raw(self.statement, 'text/plain'), self.image, self.predicate)


class OriginTests(unittest.TestCase):
    def test_only_executed_local_fixture_can_supply_evidence(self):
        from pathlib import Path
        from scripts.p4_attachment import evidence_predicate
        lock = json.loads((Path(__file__).resolve().parents[2] / 'toolchain.lock.json').read_text())
        tools = lock['profiles']['darwin-arm64']
        pin = lock['images']['p3_patched']
        digest = pin['linux_arm64_digest']
        api = 'http://127.0.0.1:15121'
        image = api[7:] + '/000000000000/us-east-1/csle-p4/demo@' + digest
        resolution = {'endpoint': api, 'requested_reference': image, 'manifest_digest': digest,
                      'config_digest': pin['config_digest']}
        receipt = {'provenance': 'emulated_aws_ecr', 'registry_url': api, 'requested_digest': digest,
                   'resolution': resolution, 'receipt_id': 'sha256:' + 'a' * 64}
        scan = {'scan_id': 'sha256:' + 'b' * 64, 'provenance': 'executed_local_trivy', 'resolution': resolution,
                'image': {'source_reference': image, 'manifest_digest': digest}, 'scanner_version': '0.76.2',
                'source_document_hash': 'sha256:' + 'c' * 64,
                'execution': {'db_content_hash': 'sha256:' + 'd' * 64,
                              'executable_hash': tools['trivy']['executable_sha256']}}
        p = evidence_predicate(image, receipt, scan, lock, tools)
        self.assertEqual(p['purpose'], 'p4-registry-transport-evidence')
        self.assertNotIn('decision', p)
        for bad_image, bad_receipt, bad_scan in (
                (image, receipt, dict(scan, provenance='imported')),
                (image, receipt, dict(scan, execution=dict(scan['execution'], executable_hash='unverified'))),
                (image, dict(receipt, registry_url='http://aws.invalid:15121'), scan),
                (image, dict(receipt, provenance='real_aws_scanning'), scan),
                (image, dict(receipt, requested_digest='foreign'), scan),
                (image, receipt, dict(scan, resolution=dict(resolution, config_digest='foreign'))),
                (image.replace('csle-p4/demo', 'other/demo'), receipt, scan)):
            with self.subTest(image=bad_image, source=bad_scan['provenance']), self.assertRaises(ValueError):
                evidence_predicate(bad_image, bad_receipt, bad_scan, lock, tools)
