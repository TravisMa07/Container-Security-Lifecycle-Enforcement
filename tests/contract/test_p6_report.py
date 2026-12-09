"""S10 expected behavior derived from HANDOFF §§5.6 and 9 and the P0 source review."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
AS_OF = "2026-11-28T03:26:00Z"
EXPECTED_CONTROLS = {
    "CIS_KUBERNETES": {"5.2.2", "5.2.3", "5.2.4", "5.2.5"},
    "NIST_SP_800_53": {"RA-5", "SI-2", "CM-6", "AC-6"},
    "PCI_DSS": {"6.3.1", "6.3.3", "11.3.1"},
}


class ReportContractTests(unittest.TestCase):
    def test_no_observations_cannot_earn_a_positive_assessment(self):
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory) / "empty.json"
            bundle.write_text(json.dumps({
                "schema_version": "1",
                "demo_label": "Fictional payment workload",
                "asset_scope": "demo/payments",
                "image_digest": "sha256:" + "a" * 64,
                "kubernetes_version": "1.35.10",
                "records": [],
            }))
            result = subprocess.run([
                sys.executable, "-m", "app", "compliance", "report",
                "--db", str(Path(directory) / "evidence.sqlite3"),
                "--bundle", str(bundle), "--as-of", AS_OF, "--format", "json",
            ], cwd=ROOT, capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
            rows = json.loads(result.stdout)["results"]
            self.assertEqual(len(rows), 11)
            for framework, controls in EXPECTED_CONTROLS.items():
                actual = {row["control_id"] for row in rows if row["framework"] == framework}
                self.assertEqual(actual, controls)
            for row in rows:
                with self.subTest(control=row["control_id"]):
                    self.assertEqual(row["assessment"], "insufficient_evidence")
                    self.assertEqual(row["evidence_ids"], [])
                    self.assertTrue(row["limitations"])
