"""Import and replay a bounded, explicitly scoped reporting dossier in the CSLE store."""

import json
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Annotated, Literal

from pydantic import Field

from app.collectors.runner import ROOT
from app.collectors.trivy import load_document, normalize_timestamp
from app.engine.lifecycle import _scan_reasons
from app.models import Digest, Identifier, Record, Text, Timestamp, canonical_json, sha256_bytes
from app.store.db import Store

MAX_BUNDLE_BYTES = 1024 * 1024

# These two envelopes are exact projections of the public P5 qualification.
# Unit tests reconstruct the projections against the original pinned publication.
P5_RECORD_HASHES = {
    "p5:qualified-predicate": "sha256:3f3893bb818d7b1341782c9bbaa09cb0a9c4c32a15bdf09ed2ee831a5062d052",
    "p5:admission-cases": "sha256:7e29fe93c8062ac615f8ae7dff561cff4eed27d780e6fe8fd4e28156cd3bf7ef",
}


class EvidenceEnvelope(Record):
    evidence_id: Identifier
    kind: Literal["pod", "coverage", "scan", "admission", "remediation", "scope_review"]
    asset_scope: Text
    image_digest: Digest | None
    observed_at: Timestamp
    provenance: Literal["synthetic_demo", "recorded_qualification"]
    payload: dict
    sha256: Digest


class Dossier(Record):
    schema_version: Literal["1"]
    demo_label: Text
    asset_scope: Text
    image_digest: Digest | None
    kubernetes_version: Identifier
    scan_id: Digest | None = None
    assessment_id: Digest | None = None
    records: Annotated[list[EvidenceEnvelope], Field(max_length=1000)]


def _read(path):
    with Path(path).open("rb") as source:
        raw = source.read(MAX_BUNDLE_BYTES + 1)
    if len(raw) > MAX_BUNDLE_BYTES:
        raise ValueError("evidence bundle exceeds byte limit")
    try:
        content = load_document(raw, MAX_BUNDLE_BYTES)
        dossier = Dossier.model_validate(content)
        ids = set()
        slots = set()
        for item in dossier.records:
            if item.evidence_id in ids:
                raise ValueError("duplicate evidence ID in report scope")
            ids.add(item.evidence_id)
            slot = item.kind
            if slot == "scope_review":
                control_id = item.payload.get("control_id")
                if not isinstance(control_id, str) or not control_id.strip() or len(control_id) > 512:
                    raise ValueError("scope review requires a text control ID")
                slot = (item.kind, control_id)
            if slot in slots:
                raise ValueError("ambiguous evidence for the same report procedure")
            slots.add(slot)
            if item.asset_scope != dossier.asset_scope or item.image_digest != dossier.image_digest:
                raise ValueError("evidence record differs from report asset scope or image digest")
            record = item.model_dump(exclude={"sha256"})
            digest = sha256_bytes(canonical_json(record).encode("utf-8"))
            if digest != item.sha256:
                raise ValueError("evidence record hash mismatch")
            if item.provenance == "recorded_qualification" or item.evidence_id in P5_RECORD_HASHES:
                if P5_RECORD_HASHES.get(item.evidence_id) != digest:
                    raise ValueError("record differs from independently pinned qualification evidence")
        for reference, kind in ((dossier.scan_id, "scan"), (dossier.assessment_id, "remediation")):
            if reference and kind in slots:
                raise ValueError("ambiguous inline and SQLite evidence of the same kind")
    except (RecursionError, UnicodeError) as exc:
        raise ValueError("invalid evidence JSON encoding or nesting") from exc
    return dossier


def _scan_envelope(store, scan_id, scope, digest):
    scan = store.get_scan(scan_id)
    if scan is None:
        raise ValueError("referenced SQLite scan does not exist")
    image = scan.get("image")
    if (scan.get("provenance") != "executed_local_trivy" or not digest
            or not isinstance(image, dict) or image.get("manifest_digest") != digest):
        raise ValueError("SQLite scan must be locally executed for the selected digest")
    profiles = json.loads((ROOT / "toolchain.lock.json").read_bytes())["profiles"]
    execution = scan.get("execution")
    if not isinstance(execution, dict) or not isinstance(scan.get("resolution"), dict):
        raise ValueError("SQLite scan lacks execution or resolution evidence")
    scanner_hash = execution.get("executable_hash")
    pinned_profile = next((name for name, profile in profiles.items()
                           if profile.get("trivy", {}).get("executable_sha256") == scanner_hash
                           and scanner_hash
                           and profile["trivy"]["version"] == "v" + str(scan.get("scanner_version"))), None)
    if pinned_profile is None:
        raise ValueError("SQLite scanner executable and version do not match a pinned host profile")
    raw = store._read_document(scan["source_document_hash"])
    report = load_document(raw)
    # Apply the existing scan trust check at acquisition. The report evaluator
    # separately assesses freshness at its caller-supplied historical cutoff.
    finished_at = execution.get("finished_at")
    trust = SimpleNamespace(trusted_scanner_hashes=[scanner_hash], assessment_at=finished_at,
                            scan_max_age_seconds=86400, db_max_age_seconds=86400)
    reasons = _scan_reasons(dict(scan, report=report), trust)
    if ("TRUSTED_SCAN_REQUIRED" in reasons or not scan["db_document_hash"]
            or (scan.get("resolution") or {}).get("method") != "verified_oci_manifest_and_config_bytes"):
        raise ValueError("SQLite scan lacks validated execution, raw report or OCI resolution")
    db_metadata = load_document(store._read_document(scan["db_document_hash"]))
    if (not isinstance(db_metadata, dict)
            or normalize_timestamp(db_metadata.get("UpdatedAt")) != scan.get("scanner_db_updated_at")
            or datetime.fromisoformat(scan["scanner_db_updated_at"]) > datetime.fromisoformat(scan["scan_timestamp"])):
        raise ValueError("SQLite scan database timestamp conflicts with the verified metadata")
    hashes = sorted({scan_id, scan["source_document_hash"], scan["db_document_hash"],
                     execution["db_content_hash"]})
    record = {
        "evidence_id": scan_id, "kind": "scan", "observed_at": finished_at,
        "asset_scope": scope, "image_digest": digest, "provenance": "sqlite_executed_scan",
        "payload": {
            "source_scan_id": scan_id, "subject_image_digest": digest, "scanner_version": scan["scanner_version"],
            "scan_result_hash": scan["source_document_hash"], "evidence_ids": hashes,
            "scan_timestamp": scan["scan_timestamp"], "scanner_db_updated_at": scan["scanner_db_updated_at"],
            "db_metadata_hash": scan["db_document_hash"], "db_content_hash": execution["db_content_hash"],
            "scanner_executable_sha256": scanner_hash, "scanner_host_profile": pinned_profile,
            "finding_ids": [finding["finding_id"] for finding in scan["findings"]],
        },
    }
    return dict(record, sha256=sha256_bytes(canonical_json(record).encode()))


def load_bundle(db_path, bundle_path):
    """Validate, atomically import, then resolve every referenced document from SQLite."""
    dossier = _read(bundle_path)
    snapshot = dossier.model_dump(exclude={"records"})
    for field in ("scan_id", "assessment_id"):
        if snapshot[field] is None:
            del snapshot[field]
    records = []
    with Store(db_path) as store:
        db = store.connection
        db.execute("BEGIN IMMEDIATE")
        try:
            documents = [item.model_dump() for item in dossier.records]
            if dossier.scan_id:
                documents.append(_scan_envelope(store, dossier.scan_id, dossier.asset_scope, dossier.image_digest))
            if dossier.assessment_id:
                from app.compliance_native import assessment_envelope
                documents.append(assessment_envelope(db, dossier.assessment_id, dossier.asset_scope, dossier.image_digest))
            if len({record["evidence_id"] for record in documents}) != len(documents):
                raise ValueError("SQLite and bundle evidence IDs conflict")
            for record in documents:
                document = canonical_json(record)
                db.execute(
                    "INSERT INTO compliance_evidence(sha256, document) VALUES (?, ?) "
                    "ON CONFLICT(sha256) DO NOTHING", (record["sha256"], document)
                )
                stored = db.execute(
                    "SELECT document FROM compliance_evidence WHERE sha256 = ?", (record["sha256"],)
                ).fetchone()
                if stored is None or stored["document"] != document:
                    raise ValueError("stored compliance evidence differs from referenced document")
                records.append(json.loads(stored["document"]))
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
    snapshot["records"] = records
    return snapshot
