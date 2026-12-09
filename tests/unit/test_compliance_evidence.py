import copy
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from app.collectors.trivy import parse_report
from app.compliance_evidence import MAX_BUNDLE_BYTES, load_bundle
from app.models import canonical_json, sha256_bytes
from app.store.db import Store
from app.store.migrations import DEFAULT_MIGRATIONS

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "demos/p6/payments.json"
P5 = ROOT / "docs/results/p5-admission-qualification.json"


def rehash(row):
    body = {key: value for key, value in row.items() if key != "sha256"}
    row["sha256"] = sha256_bytes(canonical_json(body).encode())


class ComplianceEvidenceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "bundle.json"
        self.db = Path(directory.name) / "csle.sqlite"
        self.bundle = json.loads(FIXTURE.read_text())

    def load(self):
        self.path.write_text(json.dumps(self.bundle))
        return load_bundle(self.db, self.path)

    def test_original_recorded_source_and_projection(self):
        raw = P5.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "ed782711b163b94ac5dfa5eede5216aa1322cb3d641aaae4b9582defc06db4b9")
        source = json.loads(raw)
        scan, admission = self.load()["records"][:2]
        self.assertEqual(scan["payload"], source["predicate"])
        self.assertEqual(scan["observed_at"], source["predicate"]["scan_timestamp"])
        cases = ("privileged-signed", "signed-host-network", "valid-dry-run")
        self.assertEqual(admission["payload"], {key: source["cases"][key] for key in cases})
        self.assertEqual(admission["observed_at"], max(source["cases"][key]["observed_at"]
                         for key in cases).replace("+00:00", "Z"))
        for record in (scan, admission):
            self.assertEqual(record["provenance"], "recorded_qualification")
            self.assertEqual(record["asset_scope"], source["namespace"])
            self.assertEqual(record["image_digest"], source["digest"])

    def test_replay_is_idempotent(self):
        self.assertEqual(self.load(), self.load())
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM compliance_evidence").fetchone()[0],
                             len(self.bundle["records"]))

    def test_hash_and_claimed_origin_checked_before_writing(self):
        self.bundle["records"][0]["payload"]["decision"] = "deny"
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            self.load()
        rehash(self.bundle["records"][0])
        with self.assertRaisesRegex(ValueError, "pinned qualification"):
            self.load()
        self.assertFalse(self.db.exists())

    def test_late_storage_conflict_rolls_back_earlier_inserts(self):
        last = self.bundle["records"][-1]
        with Store(self.db) as store:
            store.connection.execute(
                "INSERT INTO compliance_evidence(sha256, document) VALUES (?, ?)",
                (last["sha256"], "{}"),
            )
        with self.assertRaisesRegex(ValueError, "stored compliance evidence"):
            self.load()
        with Store(self.db) as store:
            contents = store.connection.execute(
                "SELECT sha256, document FROM compliance_evidence"
            ).fetchall()
            self.assertEqual([tuple(row) for row in contents], [(last["sha256"], "{}")])

    def test_duplicate_ids_conflicting_scopes_and_slots(self):
        record = self.bundle["records"][-1]
        self.bundle["records"].append(copy.deepcopy(record))
        with self.assertRaisesRegex(ValueError, "duplicate evidence"):
            self.load()
        record["evidence_id"] = "demo:second-review"
        rehash(record)
        with self.assertRaisesRegex(ValueError, "ambiguous evidence"):
            self.load()
        self.bundle["records"].pop()
        record["asset_scope"] = "elsewhere"
        rehash(record)
        with self.assertRaisesRegex(ValueError, "scope or image digest"):
            self.load()

    def test_dangling_and_conflicting_native_scan_references(self):
        self.bundle["scan_id"] = "sha256:" + "f" * 64
        with self.assertRaisesRegex(ValueError, "ambiguous inline and SQLite"):
            self.load()
        self.bundle["records"] = []
        with self.assertRaisesRegex(ValueError, "SQLite scan does not exist"):
            self.load()

    def test_imported_sqlite_scan_is_ineligible(self):
        raw = (ROOT / "tests/fixtures/p1/trivy-synthetic.json").read_bytes()
        ref = json.loads(raw)["Metadata"]["RepoDigests"][0]
        parsed = parse_report(raw, ref, "0.76.2")
        with Store(self.db) as store:
            scan_id = store.save_scan(parsed, raw)["scan_id"]
        self.bundle.update(records=[], scan_id=scan_id, image_digest=parsed.image.manifest_digest)
        with self.assertRaisesRegex(ValueError, "must be locally executed"):
            self.load()

    def test_unpinned_or_incomplete_sqlite_execution_is_rejected(self):
        raw = (ROOT / "tests/fixtures/p1/trivy-synthetic.json").read_bytes()
        ref = json.loads(raw)["Metadata"]["RepoDigests"][0]
        parsed = parse_report(raw, ref, "0.76.2")
        self.bundle.update(records=[], image_digest=parsed.image.manifest_digest)
        with Store(self.db) as store:
            incomplete = store.save_scan(
                parsed, raw, provenance="executed_local_trivy",
                resolution={"manifest_digest": parsed.image.manifest_digest},
                execution={"scanner_version": "0.76.2", "executable_hash": "sha256:" + "0" * 64},
            )
        self.bundle["scan_id"] = incomplete["scan_id"]
        with self.assertRaisesRegex(ValueError, "pinned host profile"):
            self.load()

    def test_native_provenance_cannot_be_submitted_as_inline_evidence(self):
        rec = self.bundle["records"][0]
        rec["provenance"] = "sqlite_executed_scan"
        rehash(rec)
        with self.assertRaises(ValueError):
            self.load()

    def test_invalid_review_control_id_is_rejected_before_import(self):
        review = self.bundle["records"][-1]
        review["payload"]["control_id"] = []
        rehash(review)
        with self.assertRaisesRegex(ValueError, "control ID"):
            self.load()
        self.assertFalse(self.db.exists())

    def test_version_five_upgrade_preserves_prior_schema_and_append_only_archive(self):
        with Store(self.db, migrations=DEFAULT_MIGRATIONS[:5]) as store:
            before = store.connection.execute("SELECT * FROM schema_migrations ORDER BY version").fetchall()
        self.load()
        with Store(self.db) as store:
            after = store.connection.execute("SELECT * FROM schema_migrations ORDER BY version").fetchall()
            self.assertEqual(before, after[:5])
            self.assertEqual(after[5]["version"], 6)
            for sql in ("DELETE FROM compliance_evidence", "UPDATE compliance_evidence SET document='{}'"):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "append-only"):
                    store.connection.execute(sql)

    def test_duplicate_json_keys_and_input_bounds(self):
        self.path.write_text('{"records":[],"records":[]}')
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            load_bundle(self.db, self.path)
        self.path.write_bytes(b" " * (MAX_BUNDLE_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "byte limit"):
            load_bundle(self.db, self.path)
