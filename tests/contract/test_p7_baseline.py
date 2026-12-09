"""Independent Job capture oracles. Synthetic inputs exercise the scorer only."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


def receipt():
    def at(second):
        return f"2026-12-09T00:00:{second:02d}Z"

    return {
        "schema_version": "1",
        "namespace": "csle-p7-contract",
        "coverage": {"start": at(0), "end": at(30), "gap_ids": []},
        "truth": [
            {"uid": "uid-control", "name": "retained", "role": "retained", "created_at": at(2)},
            {"uid": "uid-short-a", "name": "a", "role": "ephemeral", "created_at": at(11)},
            {"uid": "uid-short-b", "name": "b", "role": "ephemeral", "created_at": at(12)},
        ],
        "periodic_snapshots": [
            {"observed_at": at(5), "complete": True, "uids": ["uid-control"]},
            {"observed_at": at(25), "complete": True, "uids": ["uid-control"]},
        ],
        "watch_events": [
            {"uid": "uid-control", "observed_at": at(3), "event_type": "ADDED"},
            {"uid": "uid-short-a", "observed_at": at(13), "event_type": "ADDED"},
            {"uid": "uid-short-a", "observed_at": at(18), "event_type": "DELETED"},
        ],
    }


class PairedJobCaptureTests(unittest.TestCase):
    def score(self, raw):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipt.json"
            path.write_text(json.dumps(raw))
            return subprocess.run([sys.executable, str(ROOT / "scripts/p7_metrics.py"), str(path)],
                                  capture_output=True, text=True)

    def test_each_known_uid_contributes_once_even_when_neither_observer_saw_it(self):
        raw = receipt()
        outcome = self.score(raw)
        self.assertEqual(outcome.returncode, 0, outcome.stderr)
        groups = json.loads(outcome.stdout)["groups"]
        for role, expected in (("ephemeral", (2, 0, 1)), ("retained", (1, 1, 1))):
            with self.subTest(role=role):
                group = groups[role]
                self.assertEqual((group["support"], group["periodic_captured"], group["watch_captured"]), expected)

    def test_periodic_capture_is_credited_to_an_ephemeral_uid_in_a_snapshot(self):
        raw = receipt()
        raw["periodic_snapshots"][-1]["uids"].append("uid-short-b")
        outcome = self.score(raw)
        self.assertEqual(outcome.returncode, 0, outcome.stderr)
        self.assertEqual(json.loads(outcome.stdout)["groups"]["ephemeral"]["periodic_captured"], 1)

    def test_ambiguous_truth_or_coverage_does_not_get_a_comparison(self):
        for condition in ("coverage_gap", "duplicate_uid", "incomplete_snapshot"):
            raw = receipt()
            if condition == "coverage_gap":
                raw["coverage"]["gap_ids"].append("gap-job-watch")
            elif condition == "incomplete_snapshot":
                raw["periodic_snapshots"][0]["complete"] = False
            else:
                raw["truth"].append(raw["truth"][0])
            with self.subTest(condition=condition):
                outcome = self.score(raw)
                self.assertNotEqual(outcome.returncode, 0)
                self.assertFalse(outcome.stdout.strip())
