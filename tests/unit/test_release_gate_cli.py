"""CLI decisions fail closed and never reuse local history after failed acquisition."""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from app.cli import main
from app.collectors.runner import ScannerError

ROOT = Path(__file__).resolve().parents[2]
SUBJECT = '127.0.0.1:15120/demo@sha256:' + 'a' * 64
POLICY = ROOT / 'policy/release-policy.json'


class ReleaseGateCLI(unittest.TestCase):
    def invoke(self, database, reference):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = main(['--db', str(database), 'policy', 'evaluate', 'image', reference,
                           '--policy', str(POLICY)])
        return status, json.loads(stdout.getvalue() or stderr.getvalue())

    def test_disallowed_registry_causes_no_external_action(self):
        with tempfile.TemporaryDirectory() as directory, patch('app.release_gate.execute_scan') as scanner:
            db = Path(directory) / 'unused.sqlite'
            status, result = self.invoke(db, SUBJECT.replace('127.0.0.1:15120', 'outside.example'))
            self.assertEqual((status, result['decision']), (1, 'deny'))
            self.assertFalse(db.exists())
            scanner.assert_not_called()

    def test_scanner_failure_never_falls_back_to_history(self):
        with patch('app.release_gate.execute_scan', side_effect=ScannerError('unavailable')), \
                patch('app.release_gate.Store', side_effect=AssertionError('consulted historical scan')):
            status, result = self.invoke('unused', SUBJECT)
        self.assertEqual((status, result['decision']), (1, 'review_required'))
        self.assertIn('SCAN_UNAVAILABLE', result['reason_codes'])

    def test_mutable_tag_rejected_before_scan(self):
        with patch('app.release_gate.execute_scan') as scanner:
            status, result = self.invoke('unused', '127.0.0.1:15120/demo:latest')
            self.assertEqual(status, 2)
            self.assertEqual(result['error']['code'], 'INVALID_INPUT')
            scanner.assert_not_called()
