"""Replay paired S2 classifications for a running and a scaled-down Deployment."""

import argparse
import json
from pathlib import Path
import re
import sys
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.collectors.trivy import parse_image_ref
from app.models import canonical_json, sha256_bytes
from scripts.p7_metrics import MAX_BYTES, _identifier, _timestamp, _unique_fields


LABELS = ("running", "configured_not_running")
EXPOSURES = (*LABELS, "unknown", "historical_observed")
REMEDIATIONS = ("open", "in_progress", "verified_in_scope", "regressed", "unknown")
VALIDITIES = ("under_investigation", "affected", "not_affected", "disputed")


def _digest(value):
    if not isinstance(value, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise ValueError("expected SHA-256 evidence or image identity")
    return value


def _object(value):
    if not isinstance(value, dict):
        raise ValueError("expected evidence object")
    return value


def _array(row, key):
    value = row.get(key)
    if not isinstance(value, list):
        raise ValueError(f"expected {key} list")
    return value


def _replicas(row, key):
    value = row.get(key)
    if type(value) is not int or value < 0:
        raise ValueError(f"expected nonnegative integer {key}")
    return value


def _runtime_digest(value):
    if isinstance(value, str):
        try:
            return parse_image_ref(value.removeprefix("docker-pullable://"))[2]
        except ValueError:
            pass
    return None


def _truth(row, stage, digest):
    if parse_image_ref(row.get("desired_image"))[2] != digest:
        raise ValueError("independent truth references an unrelated image")
    pods = [_identifier(uid) for uid in _array(row, "pod_uids")]
    images = [_runtime_digest(ref) for ref in _array(row, "runtime_image_ids")]
    if len(set(pods)) != len(pods) or len(images) != len(pods):
        raise ValueError("ambiguous truth Pod/runtime identities")
    replicas = _replicas(row, "replicas")
    ready = _replicas(row, "ready_replicas")
    if stage == "running" and replicas == ready == len(pods) == 1 and images == [digest]:
        return "running"
    if stage == "scaled_zero" and replicas == ready == len(pods) == 0:
        return "configured_not_running"
    raise ValueError("independent API truth did not establish the controlled exposure")


def _periodic(row, digest):
    if row.get("complete") is not True:
        raise ValueError("incomplete periodic inventory")
    _replicas(row, "replicas")
    desired = _runtime_digest(row.get("desired_image"))
    running = set()
    uids = set()
    for item in _array(row, "pods"):
        pod = _object(item)
        uid = _identifier(pod.get("uid"))
        if uid in uids:
            raise ValueError("duplicate Pod UID in periodic inventory")
        uids.add(uid)
        phase = _identifier(pod.get("phase"))
        if type(pod.get("running")) is not bool or type(pod.get("ready")) is not bool:
            raise ValueError("missing periodic container state")
        if phase == "Running" and pod["running"]:
            running.add(_runtime_digest(pod.get("runtime_image_id")))
    if digest in running:
        return "running"
    if None in running or desired != digest:
        return "unknown"
    return "configured_not_running"


def _watch(row, receipt, scope):
    if (row.get("finding_id") != receipt["finding_id"] or row.get("image_digest") != receipt["image_digest"]
            or row.get("inventory_scope") != scope or row.get("coverage_gap_ids") != []):
        raise ValueError("watch assessment differs in finding, image, scope or coverage")
    _digest(row.get("assessment_id"))
    for key, validate in (("reason_codes", _identifier), ("evidence_ids", _identifier)):
        values = [validate(v) for v in _array(row, key)]
        if not values or len(values) != len(set(values)):
            raise ValueError(f"missing or duplicate watch {key}")
    _identifier(row.get("recommendation"))
    if (row.get("exposure") not in EXPOSURES or row.get("validity") not in VALIDITIES
            or row.get("remediation") not in REMEDIATIONS):
        raise ValueError("unrecognized watch classification")
    return row["exposure"]


def _classes(points, method):
    rows = {}
    for label in LABELS:
        support = sum(p["truth"] == label for p in points)
        predicted = sum(p[method] == label for p in points)
        tp = sum(p["truth"] == p[method] == label for p in points)
        rows[label] = {"support": support, "tp": tp, "fp": predicted - tp, "fn": support - tp,
                       "precision": tp / predicted if predicted else None,
                       "recall": tp / support if support else None}
    return rows


def score(receipt):
    _object(receipt)
    if receipt.get("schema_version") != "1":
        raise ValueError("unsupported S2 receipt version")
    digest = _digest(receipt.get("image_digest"))
    _digest(receipt.get("scan_id"))
    _digest(receipt.get("finding_id"))
    uid = _identifier(receipt.get("deployment_uid"))
    cluster = _identifier(receipt.get("cluster"))
    namespace = _identifier(receipt.get("namespace"))
    scope = f"cluster/{quote(cluster, safe='')}/namespaces/{quote(namespace, safe='')}"
    if receipt.get("validity") not in VALIDITIES:
        raise ValueError("expected original finding validity")
    stages = [_object(row) for row in _array(receipt, "stages")]
    if [s.get("stage") for s in stages] != ["running", "scaled_zero"]:
        raise ValueError("S2 requires the running and scaled-zero checkpoints in order")
    points = []
    prior = None
    for stage in stages:
        truth, periodic, watch = (_object(stage.get(k)) for k in ("truth", "periodic", "watch"))
        if truth.get("deployment_uid") != uid or periodic.get("deployment_uid") != uid:
            raise ValueError("mismatched Deployment UID")
        t = _timestamp(truth.get("observed_at"))
        p = _timestamp(periodic.get("observed_at"))
        w = _timestamp(watch.get("assessment_at"))
        if not t <= p <= w or prior is not None and prior >= t:
            raise ValueError("invalid paired observation times")
        prior = w
        points.append({"stage": stage["stage"], "truth": _truth(truth, stage["stage"], digest),
                       "periodic": _periodic(periodic, digest), "watch": _watch(watch, receipt, scope),
                       "assessment_id": watch["assessment_id"], "watch_remediation": watch["remediation"],
                       "watch_validity": watch["validity"]})
    if points[0]["assessment_id"] == points[1]["assessment_id"]:
        raise ValueError("distinct observation times require distinct assessments")
    false_closures = sum(point["watch_remediation"] == "verified_in_scope" for point in points)
    return {
        "schema_version": "1", "cluster": cluster, "namespace": namespace, "image_digest": digest,
        "finding_id": receipt["finding_id"], "original_validity": receipt["validity"],
        "canonical_receipt_sha256": sha256_bytes(canonical_json(receipt).encode()),
        "checkpoints": points, "methods": {
            "periodic": {"classes": _classes(points, "periodic"), "false_closures": None},
            "watch": {"classes": _classes(points, "watch"),
                      "false_closures": {"count": false_closures, "support": len(points)},
                      "validity_changes": sum(point["watch_validity"] != receipt["validity"] for point in points)},
        },
        "limits": "One digest-bound finding, one Deployment and two deliberately stable checkpoints. "
                  "The periodic observer classifies exposure only.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    args = parser.parse_args()
    try:
        with args.receipt.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("S2 receipt exceeds byte limit")
        result = score(json.loads(raw, object_pairs_hook=_unique_fields))
        print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
    except (ValueError, OSError, RecursionError) as error:
        print(error, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
