"""Adversarial scope, exact identity, and time invariants for admission manifests."""
from pathlib import Path
import unittest

from app.admission import render
from app.attestation import TYPE
from app.models import sha256_bytes
from app.release_policy import load_policy


class AdmissionManifestTests(unittest.TestCase):
    def setUp(self):
        self.ns = 'csle-p5-test'
        self.digest = 'sha256:' + '1' * 64
        self.ref = '172.19.0.2:5000/csle-p5/test@' + self.digest
        self.pem = '-----BEGIN PUBLIC KEY-----\nZXhhbXBsZQ==\n-----END PUBLIC KEY-----\n'
        self.policy = load_policy(Path(__file__).resolve().parents[2] / 'policy/release-policy.json')
        signer = sha256_bytes(self.pem.encode())
        self.trust = {'schema_version': '1', 'policy_hash': self.policy.policy_hash,
                      'signer_identity': signer, 'public_key': '/tmp/local.pub',
                      'max_age_seconds': 3600, 'active_assessment_id': 'a' * 32}
        self.predicate = {
            'schema_version': '1', 'predicate_type': TYPE, 'subject_image_digest': self.digest,
            'assessment_id': self.trust['active_assessment_id'], 'decision': 'allow', 'policy_id': self.policy.policy_id,
            'policy_version': self.policy.policy_version, 'policy_hash': self.policy.policy_hash,
            'scan_result_hash': self.digest, 'scanner_version': self.policy.scanner_version,
            'scan_timestamp': '2026-11-27T16:00:00Z', 'scanner_db_updated_at': '2026-11-27T15:00:00Z',
            'issued_at': '2026-11-27T16:00:01Z', 'timestamp': '2026-11-27T16:00:01Z',
            'expires_at': '2026-11-27T16:01:00Z', 'signer_identity': signer,
            'reason_codes': ['POLICY_SATISFIED'], 'evidence_ids': [self.digest]}

    def render(self, **changes):
        return render(**(dict(namespace=self.ns, node_reference=self.ref, public_pem=self.pem,
                              policy=self.policy, trust=self.trust, predicate=self.predicate) | changes))

    def test_exact_namespace_fail_closed_and_ephemeral_update(self):
        manifests = self.render()
        self.assertEqual([m['kind'] for m in manifests], ['ImageValidatingPolicy',
                         'ValidatingAdmissionPolicy', 'ValidatingAdmissionPolicyBinding'])
        for manifest in manifests[:2]:
            spec = manifest['spec']
            self.assertEqual(spec['failurePolicy'], 'Fail')
            match = spec['matchConstraints']
            self.assertEqual(match['namespaceSelector'], {'matchLabels': {'kubernetes.io/metadata.name': self.ns}})
            rule, = match['resourceRules']
            self.assertEqual(set(rule['resources']), {'pods', 'pods/ephemeralcontainers'})
            self.assertEqual(set(rule['operations']), {'CREATE', 'UPDATE'})
        self.assertEqual(manifests[2]['spec']['policyName'], manifests[1]['metadata']['name'])
        self.assertEqual(manifests[2]['spec']['validationActions'], ['Deny'])

    def test_reject_unbounded_scope_and_mismatched_admin_inputs(self):
        for changes in [{'namespace': 'default'}, {'namespace': 'csle-p5-x*'},
                        {'node_reference': self.ref.split('@')[0]+':latest'},
                        {'node_reference': self.ref.replace(self.digest, 'sha256:'+'2'*64)},
                        {'public_pem': self.pem+'x'}, {'trust': dict(self.trust, policy_hash=self.digest)},
                        {'trust': dict(self.trust, active_assessment_id='different')},
                        {'predicate': dict(self.predicate, decision='deny')},
                        {'predicate': dict(self.predicate, predicate_type='https://example.invalid/test')}]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.render(**changes)

    def test_crypto_freshness_and_identity_for_all_three_container_types(self):
        spec = self.render()[0]['spec']
        rules = '\n'.join(v['expression'] for v in spec['validations'])
        for token in ['images.containers', 'images.initContainers', 'images.ephemeralContainers',
                      'verifyAttestationSignatures', 'extractPayload', 'time.now()', 'expires_at',
                      'scan_timestamp', 'scanner_db_updated_at', self.policy.policy_hash,
                      self.trust['active_assessment_id'], self.ref]:
            self.assertIn(token, rules)
        self.assertEqual(spec['attestations'][0]['intoto']['type'], TYPE)
        self.assertEqual(spec['attestors'][0]['cosign']['key']['data'], self.pem)

    def test_hardening_independent_of_signature(self):
        rules = self.render()[1]['spec']['validations']
        expressions = '\n'.join(v['expression'] for v in rules)
        for token in ['hostNetwork', 'hostPID', 'hostIPC', 'hostPath', 'runAsNonRoot', 'runAsUser',
                      'allowPrivilegeEscalation', 'privileged', 'capabilities', 'ephemeralContainers',
                      'initContainers', self.ref]:
            self.assertIn(token, expressions)
        self.assertNotIn('verifyAttestationSignatures', expressions)
