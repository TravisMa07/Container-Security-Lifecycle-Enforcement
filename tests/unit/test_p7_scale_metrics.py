"""S2 scorer handling for partial identities, contradictory predictions and receipt timing."""

import unittest

from scripts.p7_scale_metrics import score
from tests.contract.test_p7_scale import example


class ScaleMetricsTests(unittest.TestCase):
    def test_periodic_running_with_an_unknown_runtime_identity_remains_unclassified(self):
        receipt = example()
        pod = receipt["stages"][0]["periodic"]["pods"][0]
        pod["runtime_image_id"] = "containerd://" + receipt["image_digest"]
        report = score(receipt)
        self.assertEqual(report["checkpoints"][0]["periodic"], "unknown")
        running = report["methods"]["periodic"]["classes"]["running"]
        self.assertEqual((running["tp"], running["fn"], running["recall"]), (0, 1, 0.0))
        self.assertIsNone(running["precision"])

    def test_invalid_stage_order_reused_assessment_and_unresolved_truth(self):
        for change in ("order", "clock", "reuse", "identity", "replica_type"):
            with self.subTest(change=change):
                receipt = example()
                original, scaled = receipt["stages"]
                if change == "order":
                    receipt["stages"].reverse()
                elif change == "clock":
                    scaled["truth"]["observed_at"] = original["watch"]["assessment_at"]
                elif change == "reuse":
                    scaled["watch"]["assessment_id"] = original["watch"]["assessment_id"]
                elif change == "identity":
                    original["truth"]["runtime_image_ids"] = ["containerd://unresolved"]
                else:
                    scaled["truth"]["replicas"] = False
                with self.assertRaises(ValueError):
                    score(receipt)

    def test_validity_changes_are_visible_separately_from_verified_remediation(self):
        receipt = example()
        receipt["stages"][1]["watch"]["validity"] = "not_affected"
        report = score(receipt)
        self.assertEqual(report["methods"]["watch"]["validity_changes"], 1)
        self.assertEqual(report["methods"]["watch"]["false_closures"]["count"], 0)
        self.assertEqual(report["checkpoints"][1]["watch_validity"], "not_affected")

    def test_ambiguous_periodic_membership_invalidates_a_paired_result(self):
        receipt = example()
        pods = receipt["stages"][0]["periodic"]["pods"]
        pods.append(dict(pods[0]))
        with self.assertRaisesRegex(ValueError, "duplicate Pod UID"):
            score(receipt)
