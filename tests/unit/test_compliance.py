"""Focused tests for the narrow, source-reviewed S10 technical procedures."""
from copy import deepcopy
from datetime import datetime, timedelta
import json
from pathlib import Path
import unittest

from app.compliance import evaluate, sources


ROOT = Path(__file__).resolve().parents[2]
CUTOFF = datetime.fromisoformat('2026-11-28T03:26:00+00:00')


class ComplianceTests(unittest.TestCase):
    def setUp(self):
        self.bundle = json.loads((ROOT / 'demos/p6/payments.json').read_text())
        self.records = {r['kind']: r for r in self.bundle['records']}

    def results(self, cutoff=CUTOFF):
        return {row['control_id']: row for row in evaluate(self.bundle, cutoff)}

    def test_freshness_includes_cutoff_and_twenty_four_hour_boundary(self):
        db = datetime.fromisoformat(self.records['scan']['payload']['scanner_db_updated_at'])
        self.assertEqual(self.results(db + timedelta(days=1))['RA-5']['assessment'], 'pass_technical_check')
        stale = self.results(db + timedelta(days=1, microseconds=1))['RA-5']
        self.assertEqual(stale['assessment'], 'insufficient_evidence')
        self.assertEqual(stale['evidence_ids'], ['p5:qualified-predicate'])

    def test_recorded_scan_cannot_be_cited_before_receipt_issuance(self):
        scan_time = datetime.fromisoformat(self.records['scan']['payload']['scan_timestamp'])
        self.assertEqual(self.results(scan_time)['RA-5']['assessment'], 'insufficient_evidence')

    def test_malformed_or_other_policy_scope_cannot_support_pass(self):
        coverage = self.records['coverage']['payload']
        bad = {'container_groups': [1, 'containers'], 'restricted_fields': 'privileged',
               'policy_version': 'unqualified', 'policy_hash': 'unqualified',
               'policy_id': 'unqualified', 'exceptions': None}
        for field, value in bad.items():
            with self.subTest(field=field):
                old, coverage[field] = coverage[field], value
                self.assertEqual(self.results()['5.2.2']['assessment'], 'insufficient_evidence')
                coverage[field] = old

    def test_privileged_adverse_observation_survives_other_collection_gaps(self):
        pod = self.records['pod']['payload']['spec']
        self.records['coverage']['payload']['unknown_identities'] = ['other-deployment']
        c = deepcopy(pod['containers'][0])
        c['name'] = 'debug'
        c['securityContext']['privileged'] = True
        pod['ephemeralContainers'].append(c)
        pod['containers'][0]['image'] = 'unresolved:tag'
        row = self.results()['5.2.2']
        self.assertEqual(row['assessment'], 'fail_technical_check')
        self.assertIn(self.records['pod']['evidence_id'], row['evidence_ids'])

    def test_ambiguous_image_reference_or_unsupported_profile_withholds_cis_conclusions(self):
        for ref in ('unresolved:tag', '@' + self.bundle['image_digest'], 'repo:tag@' + self.bundle['image_digest']):
            with self.subTest(ref=ref):
                self.records['pod']['payload']['spec']['containers'][0]['image'] = ref
                self.assertEqual(self.results()['5.2.2']['assessment'], 'insufficient_evidence')
        self.bundle['kubernetes_version'] = '1.37'
        self.assertEqual(self.results()['5.2.3']['assessment'], 'insufficient_evidence')

    def test_imported_receipt_cannot_establish_a_real_scan_or_real_admission(self):
        for key in ('scan', 'admission'):
            self.records[key]['provenance'] = 'synthetic_demo'
        rows = self.results()
        self.assertEqual(rows['5.2.2']['assessment'], 'insufficient_evidence')
        self.assertEqual(rows['RA-5']['assessment'], 'insufficient_evidence')

    def test_replacement_needs_replayed_assessment_and_same_scan(self):
        record = dict(self.records['coverage'], kind='remediation', evidence_id='demo:remediation',
                      payload={'remediation': 'verified_in_scope', 'replacement_digest': self.bundle['image_digest'],
                               'coverage_gap_ids': [], 'unknown_observations': [], 'remaining_references': []})
        self.bundle['records'].append(record)
        self.assertEqual(self.results()['SI-2']['assessment'], 'insufficient_evidence')
        record['provenance'] = 'sqlite_lifecycle_assessment'
        record['payload']['source_assessment_id'] = 'sha256:' + 'a' * 64
        scan_id = 'sha256:' + 'b' * 64
        self.records['scan']['provenance'] = 'sqlite_executed_scan'
        self.records['scan']['payload']['source_scan_id'] = scan_id
        record['payload']['verification'] = {'fixed_scan_evidence_ids': []}
        self.assertEqual(self.results()['SI-2']['assessment'], 'insufficient_evidence')
        record['payload']['verification']['fixed_scan_evidence_ids'].append(scan_id)
        rows = self.results()
        self.assertEqual(rows['SI-2']['assessment'], 'pass_technical_check')
        self.assertEqual(rows['6.3.3']['assessment'], 'requires_review')
        self.bundle['records'].remove(self.records['scan'])
        record['payload']['remaining_references'] = ['still-deployable']
        self.assertEqual(self.results()['6.3.3']['assessment'], 'fail_technical_check')

    def test_current_mapping_catalog_matches_reviewed_publication_digests_and_locators(self):
        reviewed = json.loads((ROOT / 'docs/results/p0-framework-source-review.json').read_text())
        catalogs = {value['framework']: value for value in sources().values()}
        for framework, key in [('CIS_KUBERNETES', 'cis'), ('PCI_DSS', 'pci')]:
            pub = catalogs[framework]
            self.assertEqual(pub['sha256'], 'sha256:' + reviewed[key]['sha256'])
            self.assertEqual(pub['framework_version'], reviewed[key]['edition'])
            for control, locator in pub['controls'].items():
                entry, = (c for c in reviewed[key]['controls'] if c['id'] == control)
                for page in (entry['pdf_pages'][0], entry['pdf_pages'][-1]):
                    self.assertIn(str(page), locator)
        nist = catalogs['NIST_SP_800_53']
        self.assertEqual(nist['sha256'], 'sha256:' + reviewed['nist']['catalog_sha256'])
        self.assertEqual(set(nist['controls']), set(reviewed['nist']['controls']))
