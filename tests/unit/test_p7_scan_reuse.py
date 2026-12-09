"""Inventory scan reuse expectations. The release gate always executes its own scan."""
import unittest
from datetime import datetime, timezone

from app.collectors.runner import reusable_scan


class ScanReuse(unittest.TestCase):
    def test_exact_evidence_and_bounded_interval(self):
        now = datetime(2026, 12, 9, tzinfo=timezone.utc)
        resolution = {'manifest_digest': 'original', 'repository': 'demo', 'platform': 'linux/arm64'}
        execution = dict(executable_hash='binary', db_content_hash='db', scanner_version='version',
                         finished_at='2026-12-08T23:59:00Z')
        scan = dict(provenance='executed_local_trivy', execution=execution, resolution=resolution,
                    db_document_hash='metadata')
        def accepts(item):
            return reusable_scan(item, resolution, 'version', 'binary', 'metadata', 'db', now, 60)
        self.assertTrue(accepts(scan))
        for changes in [dict(provenance='imported'), dict(resolution={**resolution, 'repository': 'alias'}),
                        dict(db_document_hash='new'), dict(resolution={**resolution, 'manifest_digest': 'new'})]:
            self.assertFalse(accepts({**scan, **changes}))
        for changes in [dict(scanner_version='new'), dict(executable_hash='other'), dict(db_content_hash='new'),
                        dict(finished_at='2026-12-08T23:58:59Z'), dict(finished_at='2026-12-09T00:01:00Z')]:
            self.assertFalse(accepts({**scan, 'execution': {**execution, **changes}}))
