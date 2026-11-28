"""Release outcomes from frozen P5 rules, using synthetic scanner evidence."""
from types import SimpleNamespace
import unittest

from app.engine.release import evaluate
from tests.unit.test_p3_engine import A, B, AT, HASH, T0, T1, ref, scan


class ReleaseGateTests(unittest.TestCase):
    def setUp(self):
        self.policy = SimpleNamespace(policy_id='local', policy_version='1', policy_hash=HASH,
            allowed_registries=['localhost:15120'], scanner_version='0.76.2',
            scan_max_age_seconds=60, db_max_age_seconds=60, exceptions=[], blocked_severities=['HIGH', 'CRITICAL'])
        self.scan = scan(A)
        self.report = self.scan.pop('report')
        self.scan['resolution'].update(requested_reference=ref(A), endpoint='http://localhost:15120',
            method='verified_oci_manifest_and_config_bytes')
        self.finding_id = self.scan['findings'][0]['finding_id']

    def check(self, decision, reason, **kwargs):
        params = dict(reference=ref(A), scan=self.scan, report=self.report, trusted_scanner_hash=HASH, at=AT)
        result = evaluate(self.policy, **(params | kwargs))
        self.assertEqual(result['decision'], decision)
        self.assertIn(reason, result['reason_codes'])
        return result

    def exception(self, **kwargs):
        fields = dict(exception_id='ticket-1', policy_version='1', finding_id=self.finding_id,
                      image_digest=A, expires_at='2026-11-19T00:01:00Z')
        self.policy.exceptions = [SimpleNamespace(**(fields | kwargs))]

    def test_registry_precedes_scan_availability(self):
        self.check('deny', 'REGISTRY_NOT_ALLOWED', reference='localhost:9999/test@'+A, scan=None, report=None)
        self.check('review_required', 'SCAN_UNAVAILABLE', scan=None, report=None)

    def test_blocked_known_finding(self):
        res = self.check('deny', 'BLOCKED_SEVERITY')
        self.assertIn(self.scan['scan_id'], res['evidence_ids'])

    def test_current_exact_exception_only(self):
        self.exception()
        res = self.check('allow', 'EXCEPTION_APPLIED')
        self.assertEqual(res['applied_exception_ids'], ['ticket-1'])
        for override in [dict(image_digest=B), dict(finding_id='other'), dict(policy_version='other'), dict(expires_at=AT)]:
            self.exception(**override)
            with self.subTest(override=override):
                self.check('deny', 'BLOCKED_SEVERITY')

    def test_untrusted_or_other_subject(self):
        self.exception()
        self.check('review_required', 'TRUSTED_SCAN_REQUIRED', trusted_scanner_hash=B)
        self.check('review_required', 'TRUSTED_SCAN_REQUIRED', reference=ref(B))
        self.policy.scanner_version = 'unconfigured'
        self.check('review_required', 'TRUSTED_SCAN_REQUIRED')
        self.policy.scanner_version = '0.76.2'
        self.scan['provenance'] = 'imported'
        self.check('review_required', 'TRUSTED_SCAN_REQUIRED')

    def test_scan_and_db_exclusive_freshness(self):
        self.exception()
        self.policy.scan_max_age_seconds = 19
        self.check('review_required', 'SCAN_STALE')
        self.policy.scan_max_age_seconds = 60
        self.policy.db_max_age_seconds = 20
        self.check('review_required', 'DB_STALE')
        self.check('review_required', 'SCAN_STALE', at=T0)
        self.scan['scanner_db_updated_at'] = AT
        self.check('review_required', 'DB_STALE', at=T1)

    def test_incomplete_coverage_and_end_of_life(self):
        self.exception()
        self.report['Metadata']['OS']['EOSL'] = True
        self.check('review_required', 'PACKAGE_COVERAGE_INCOMPLETE')
        self.report['Metadata']['OS'].pop('EOSL')
        for packages in [None, [], [{}], [{'Name':'crypto','Version':''}]]:
            self.report['Results'][0]['Packages'] = packages
            with self.subTest(packages=packages):
                self.check('review_required', 'PACKAGE_COVERAGE_INCOMPLETE')
        self.report['Results'] = []
        self.check('review_required', 'PACKAGE_COVERAGE_INCOMPLETE')

    def test_unknown_cannot_be_waived_and_clean_fresh_can_pass(self):
        self.exception()
        self.scan['findings'][0]['severity'] = 'UNKNOWN'
        self.report['Results'][0]['Vulnerabilities'][0]['Severity'] = 'UNKNOWN'
        self.check('review_required', 'UNKNOWN_SEVERITY')
        self.report['Results'][0].pop('Vulnerabilities')
        self.scan['findings'] = []
        self.check('allow', 'POLICY_SATISFIED')

    def test_raw_blocked_row_must_not_disappear_from_normalized_findings(self):
        self.scan['findings'] = []
        self.check('review_required', 'FINDING_EVIDENCE_MISMATCH')
