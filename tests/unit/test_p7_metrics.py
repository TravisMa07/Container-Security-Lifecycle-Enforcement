"""Time, membership and input validation for the paired Job experiment."""

import unittest

from scripts.p7_metrics import score


def specimen():
    return {
        "schema_version": "1",
        "namespace": "csle-p7-scorer",
        "coverage": {"start": "2026-12-09T10:00:00Z", "end": "2026-12-09T10:01:00Z", "gap_ids": []},
        "truth": [
            {"name": "job", "uid": "control", "role": "retained", "created_at": "2026-12-09T10:00:01Z"},
            {"name": "job", "uid": "short", "role": "ephemeral", "created_at": "2026-12-09T10:00:06Z"},
        ],
        "periodic_snapshots": [
            {"observed_at": "2026-12-09T10:00:05Z", "complete": True, "uids": ["control"]},
            {"observed_at": "2026-12-09T10:01:00Z", "complete": True, "uids": ["control"]},
        ],
        "watch_events": [
            {"observed_at": "2026-12-09T10:00:08.5Z", "uid": "short", "event_type": "DELETED"},
            {"observed_at": "2026-12-09T10:00:06.125Z", "uid": "short", "event_type": "ADDED"},
        ],
    }


class ObservationTests(unittest.TestCase):
    def test_match_uid_and_take_earliest_recorded_observation(self):
        report = score(specimen())
        control, short = report["jobs"]
        self.assertEqual((control["uid"], control["periodic_delay_seconds"], control["watch_delay_seconds"]),
                         ("control", 4, None))
        self.assertEqual((short["uid"], short["periodic_delay_seconds"], short["watch_delay_seconds"]),
                         ("short", None, 0.125))
        self.assertEqual(report["groups"]["retained"]["watch_missed_uids"], ["control"])
        self.assertEqual(report["groups"]["ephemeral"]["watch_capture_proportion"], 1)
        replay = specimen()
        replay["watch_events"].reverse()
        self.assertEqual(score(replay)["groups"], report["groups"])
        self.assertNotEqual(score(replay)["canonical_receipt_sha256"], report["canonical_receipt_sha256"])

    def test_ambiguous_members_and_unsupported_events(self):
        for field, value in (("uids", ["control", "control"]), ("uids", ["other"]), ("uids", None)):
            with self.subTest(value=value):
                run = specimen()
                run["periodic_snapshots"][0][field] = value
                with self.assertRaises(ValueError):
                    score(run)
        run = specimen()
        run["watch_events"][0]["event_type"] = "BOOKMARK"
        with self.assertRaisesRegex(ValueError, "event type"):
            score(run)

    def test_inconsistent_clocks_and_missing_control(self):
        for table, key, value in [
            ("watch_events", "observed_at", "2026-12-09T10:00:04Z"),
            ("watch_events", "observed_at", "2026-12-09T10:01:01Z"),
            ("periodic_snapshots", "observed_at", "2026-12-09T10:01:00Z"),
            ("truth", "created_at", "2026-12-09T10:00:04"),
            ("truth", "role", "ephemeral"),
        ]:
            with self.subTest(table=table, key=key, value=value):
                run = specimen()
                run[table][0][key] = value
                with self.assertRaises(ValueError):
                    score(run)
