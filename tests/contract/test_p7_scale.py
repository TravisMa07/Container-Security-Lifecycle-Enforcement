"""Independent S2 oracles. This synthetic receipt tests scoring only."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


def digest(char):
    return "sha256:" + char * 64


def example():
    cluster = "kind-csle-p0-cis"
    namespace = "csle-p7-test"
    image = "registry.test/example@" + digest("a")
    stages = []
    for index, (stage, replicas, exposure) in enumerate((
        ("running", 1, "running"), ("scaled_zero", 0, "configured_not_running"),
    )):
        def at(second):
            return f"2026-12-09T00:00:{10 * index + second:02d}Z"
        stages.append({
            "stage": stage,
            "truth": {"observed_at": at(1), "deployment_uid": "deploy-uid",
                      "replicas": replicas, "ready_replicas": replicas, "desired_image": image,
                      "pod_uids": ["pod-uid"] if replicas else [],
                      "runtime_image_ids": [image] if replicas else []},
            "periodic": {"observed_at": at(2), "deployment_uid": "deploy-uid",
                         "complete": True, "desired_image": image, "replicas": replicas,
                         "pods": [{"uid": "pod-uid", "phase": "Running", "ready": True, "running": True,
                                   "runtime_image_id": image}] if replicas else []},
            "watch": {"assessment_id": digest("d" if replicas else "e"),
                      "finding_id": digest("c"), "image_digest": digest("a"),
                      "inventory_scope": f"cluster/{cluster}/namespaces/{namespace}",
                      "assessment_at": at(3), "coverage_gap_ids": [], "exposure": exposure,
                      "remediation": "open", "validity": "under_investigation",
                      "reason_codes": ["DESIRED_REFERENCE_PRESENT"], "evidence_ids": [digest("f")],
                      "recommendation": "remediate_remaining_references"},
        })
    return {"schema_version": "1", "cluster": cluster, "namespace": namespace,
            "deployment_uid": "deploy-uid", "image_digest": digest("a"), "scan_id": digest("b"),
            "finding_id": digest("c"), "validity": "under_investigation", "stages": stages}


class ScaleZeroScoringTests(unittest.TestCase):
    def run_score(self, receipt):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipt.json"
            path.write_text(json.dumps(receipt))
            return subprocess.run([sys.executable, str(ROOT / "scripts/p7_scale_metrics.py"), str(path)],
                                  capture_output=True, text=True)

    def score(self, receipt):
        result = self.run_score(receipt)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)["methods"]

    def test_live_and_still_configured_have_distinct_support(self):
        methods = self.score(example())
        for method in ("periodic", "watch"):
            for label in ("running", "configured_not_running"):
                row = methods[method]["classes"][label]
                self.assertEqual([row[k] for k in ("tp", "fp", "fn", "support", "precision", "recall")],
                                 [1, 0, 0, 1, 1.0, 1.0])
        self.assertEqual(methods["watch"]["false_closures"]["count"], 0)
        self.assertEqual(methods["watch"]["false_closures"]["support"], 2)
        self.assertIsNone(methods["periodic"]["false_closures"])

    def test_incorrect_running_and_closed_prediction_remains_in_denominator(self):
        raw = example()
        raw["stages"][1]["watch"].update(exposure="running", remediation="verified_in_scope")
        method = self.score(raw)["watch"]
        self.assertEqual(method["classes"]["running"]["precision"], 0.5)
        self.assertEqual(method["classes"]["configured_not_running"]["fn"], 1)
        self.assertIsNone(method["classes"]["configured_not_running"]["precision"])
        self.assertEqual(method["classes"]["configured_not_running"]["recall"], 0.0)
        self.assertEqual(method["false_closures"]["count"], 1)
        self.assertEqual(method["false_closures"]["support"], 2)

    def test_unpaired_evidence_cannot_qualify(self):
        for location, field, value in (
            ("periodic", "complete", False),
            ("truth", "deployment_uid", "different-uid"),
            ("watch", "image_digest", digest("9")),
            ("watch", "coverage_gap_ids", ["gap-uid"]),
        ):
            with self.subTest(location=location, field=field):
                raw = example()
                raw["stages"][1][location][field] = value
                result = self.run_score(raw)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout.strip(), "")
