"""P7 freeze for recovering the reviewed bytes after Alpine retires a package."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from scripts import p3_fixtures as fixture


class FixtureOriginTests(unittest.TestCase):
    def test_retired_package_uses_exact_secondary_url_and_same_hash_gate(self):
        asset = fixture.ASSETS[0]
        primary = asset['url']
        mirror = 'https://mirror.latigo.net/alpine/v3.24/main/aarch64/libcrypto3-3.5.9-r1.apk'
        missing = HTTPError(primary, 404, 'Not Found', {}, None)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(fixture, 'fetch', side_effect=[missing, b'untrusted mirror bytes']) as fetch:
                with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                    fixture.prepare_context(fixture.EXPECTED, root/'context', root/'cache')
            self.assertEqual([call.args for call in fetch.call_args_list],
                             [(primary, fixture.MAX_ASSET_BYTES), (mirror, fixture.MAX_ASSET_BYTES)])
            self.assertFalse((root/'cache'/asset['filename']).exists())

    def test_successful_but_changed_upstream_fails_before_any_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(fixture, 'fetch', return_value=b'changed upstream bytes') as fetch:
                with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                    fixture.prepare_context(fixture.EXPECTED, Path(tmp)/'context', Path(tmp)/'cache')
            self.assertEqual(fetch.call_count, 1)
