"""S10 expected behavior derived from HANDOFF §§5.6 and 9 and the P0 source review."""
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlparse

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource


ROOT = Path(__file__).resolve().parents[2]
AS_OF = "2026-11-28T03:26:00Z"
SAMPLE = ROOT / "demos/p6/payments.json"
EXPECTED = {
    "CIS_KUBERNETES": {
        "5.2.2": "pass_technical_check",
        "5.2.3": "fail_technical_check",
        "5.2.4": "insufficient_evidence",
        "5.2.5": "pass_technical_check",
    },
    "NIST_SP_800_53": {
        "RA-5": "pass_technical_check",
        "SI-2": "not_applicable_with_justification",
        "CM-6": "pass_technical_check",
        "AC-6": "pass_technical_check",
    },
    "PCI_DSS": {
        "6.3.1": "requires_review",
        "6.3.3": "insufficient_evidence",
        "11.3.1": "requires_review",
    },
}
PUBLISHERS = {
    "CIS_KUBERNETES": "cisecurity.org",
    "NIST_SP_800_53": "nist.gov",
    "PCI_DSS": "pcisecuritystandards.org",
}


def record_digest(record):
    content = {key: value for key, value in record.items() if key != "sha256"}
    raw = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(raw.encode()).hexdigest()


class RenderedReport(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.words = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)

    def handle_data(self, data):
        self.words.append(data)


class ReportContractTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.db = self.directory / "evidence.sqlite3"

    def invoke(self, bundle, as_of=AS_OF, fmt="json"):
        return subprocess.run([
            sys.executable, "-m", "app", "compliance", "report",
            "--db", str(self.db), "--bundle", str(bundle),
            "--as-of", as_of, "--format", fmt,
        ], cwd=ROOT, capture_output=True, text=True, check=False)

    def report(self, bundle=SAMPLE, **kwargs):
        result = self.invoke(bundle, **kwargs)
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        return json.loads(result.stdout)

    def write_input(self, value):
        bundle = self.directory / "test.json"
        bundle.write_text(json.dumps(value))
        return bundle

    def test_no_observations_cannot_earn_a_positive_assessment(self):
        bundle = self.write_input({
            "schema_version": "1",
            "demo_label": "Fictional payment workload",
            "asset_scope": "demo/payments",
            "image_digest": "sha256:" + "a" * 64,
            "kubernetes_version": "1.35.10",
            "records": [],
        })
        rows = self.report(bundle)["results"]
        self.assertEqual(len(rows), 11)
        for framework, controls in EXPECTED.items():
            actual = {row["control_id"] for row in rows if row["framework"] == framework}
            self.assertEqual(actual, set(controls))
        for row in rows:
            with self.subTest(control=row["control_id"]):
                self.assertEqual(row["assessment"], "insufficient_evidence")
                self.assertEqual(row["evidence_ids"], [])
                self.assertTrue(row["limitations"])

    def test_fictional_case_matches_reviewed_sources_and_expected_states(self):
        report = self.report()
        schemas = [json.loads(path.read_text()) for path in
                   (ROOT / "contracts/v1").glob("*.schema.json")]
        registry = Registry().with_resources(
            (schema["$id"], Resource.from_contents(schema)) for schema in schemas
        )
        schema = next(item for item in schemas if item["$id"].endswith(":compliance-evidence"))
        validator = Draft202012Validator(schema, registry=registry, format_checker=FormatChecker())
        review = json.loads((ROOT / "docs/results/p0-framework-source-review.json").read_text())
        source_hashes = {
            "CIS_KUBERNETES": review["cis"]["sha256"],
            "NIST_SP_800_53": review["nist"]["catalog_sha256"],
            "PCI_DSS": review["pci"]["sha256"],
        }
        rows = report["results"]
        self.assertEqual(len(rows), 11)
        for framework, expected in EXPECTED.items():
            actual = {row["control_id"]: row["assessment"] for row in rows
                      if row["framework"] == framework}
            self.assertEqual(actual, expected)
        for row in rows:
            with self.subTest(control=row["control_id"]):
                validator.validate(row)
                source = report["sources"][row["source_review_id"]]
                self.assertEqual(source["framework_version"], row["framework_version"])
                self.assertEqual(source["sha256"], "sha256:" + source_hashes[row["framework"]])
                self.assertTrue(source["controls"][row["control_id"]])
                self.assertEqual(row["reference_url"], source["reference_url"])
                self.assertEqual(row["asset_scope"], report["asset_scope"])
                publisher = PUBLISHERS[row["framework"]]
                hostname = urlparse(row["reference_url"]).hostname
                self.assertTrue(hostname == publisher or hostname.endswith("." + publisher))
                for ref in row["evidence_ids"]:
                    record = report["evidence"][ref]
                    self.assertTrue(record["observed_at"])
                    self.assertEqual(record["sha256"], record_digest(record))
                if row["assessment"] == "not_applicable_with_justification":
                    self.assertTrue(row["reviewer"])
                    self.assertTrue(row["applicability_justification"].strip())

    def test_fixed_inputs_reproduce_the_same_report_across_sqlite_files(self):
        first = self.report()
        self.assertEqual(self.report(), first)
        self.db = self.directory / "fresh.sqlite3"
        self.assertEqual(self.report(), first)

    def test_later_and_earlier_cutoffs_withhold_unsupported_conclusions(self):
        for as_of in ("2027-01-01T00:00:00Z", "2025-01-01T00:00:00Z"):
            with self.subTest(as_of=as_of):
                rows = self.report(as_of=as_of)["results"]
                self.assertTrue(all(row["assessment"] == "insufficient_evidence" for row in rows))

    def test_coverage_gaps_and_unknown_identities_block_positive_cis_conclusions(self):
        for field in ("coverage_gap_ids", "unknown_identities"):
            with self.subTest(field=field):
                self.db = self.directory / f"{field}.sqlite3"
                bundle = json.loads(SAMPLE.read_text())
                coverage = next(record for record in bundle["records"] if record["kind"] == "coverage")
                coverage["payload"][field] = ["demo:unobserved"]
                coverage["sha256"] = record_digest(coverage)
                report = self.report(self.write_input(bundle))
                rows = {row["control_id"]: row for row in report["results"]}
                for control in ("5.2.2", "5.2.5"):
                    self.assertEqual(rows[control]["assessment"], "insufficient_evidence")
                self.assertIn("demo:unobserved", json.dumps(report["evidence"]))

    def test_unrelated_policy_revision_cannot_borrow_a_historical_denial(self):
        bundle = json.loads(SAMPLE.read_text())
        coverage = next(record for record in bundle["records"] if record["kind"] == "coverage")
        coverage["payload"]["policy_version"] = "unknown-version"
        coverage["sha256"] = record_digest(coverage)
        report = self.report(self.write_input(bundle))
        rows = {row["control_id"]: row for row in report["results"]}
        self.assertEqual(rows["5.2.2"]["assessment"], "insufficient_evidence")
        self.assertEqual(rows["5.2.5"]["assessment"], "insufficient_evidence")

    def test_blank_justification_cannot_earn_inapplicability(self):
        bundle = json.loads(SAMPLE.read_text())
        review = next(record for record in bundle["records"] if record["kind"] == "scope_review")
        review["payload"]["justification"] = "   "
        review["sha256"] = record_digest(review)
        result = self.invoke(self.write_input(bundle))
        if result.returncode == 0:
            row = next(row for row in json.loads(result.stdout)["results"] if row["control_id"] == "SI-2")
            self.assertIn(row["assessment"], {"requires_review", "insufficient_evidence"})
        else:
            self.assertNotIn('"results"', result.stdout)

    def test_altered_evidence_hash_is_rejected(self):
        bundle = json.loads(SAMPLE.read_text())
        record = bundle["records"][0]
        record["observed_at"] = "2026-11-28T03:25:59Z"
        result = self.invoke(self.write_input(bundle))
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('"results"', result.stdout)

    def test_html_prints_the_same_assessments_and_renders_untrusted_text_literally(self):
        bundle = json.loads(SAMPLE.read_text())
        marker = "<demo-tag>fictional payment workload</demo-tag>"
        bundle["demo_label"] = marker
        path = self.write_input(bundle)
        report = self.report(path)
        result = self.invoke(path, fmt="html")
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        document = RenderedReport()
        document.feed(result.stdout)
        text = " ".join(document.words)
        self.assertNotIn("demo-tag", document.tags)
        self.assertIn(marker, text)
        self.assertIn(report["disclaimer"], text)
        for row in report["results"]:
            self.assertIn(row["control_id"], text)
            self.assertIn(row["assessment"], text)
