"""Score two observers against the same independent set of Kubernetes Job UIDs."""

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import sys


ROLES = ("ephemeral", "retained")
MAX_BYTES = 8 * 1024 * 1024
UTC = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00)")


def _timestamp(value):
    if not isinstance(value, str) or not UTC.fullmatch(value):
        raise ValueError("expected UTC observation time with at most microsecond precision")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _identifier(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 512:
        raise ValueError("expected a bounded, nonempty identity")
    return value


def _list(row, key):
    items = row.get(key)
    if not isinstance(items, list):
        raise ValueError(f"expected a list for {key}")
    return items


def _rows(row, key):
    items = _list(row, key)
    if not all(isinstance(item, dict) for item in items):
        raise ValueError(f"expected objects in {key}")
    return items


def score(receipt):
    if not isinstance(receipt, dict) or receipt.get("schema_version") != "1":
        raise ValueError("unsupported paired capture receipt")
    namespace = _identifier(receipt.get("namespace"))
    coverage = receipt.get("coverage")
    if not isinstance(coverage, dict) or coverage.get("gap_ids") != []:
        raise ValueError("paired comparison requires recorded, gap-free Job coverage")
    start = _timestamp(coverage.get("start"))
    end = _timestamp(coverage.get("end"))
    if end <= start:
        raise ValueError("Job coverage interval must have positive duration")

    def within_window(raw):
        moment = _timestamp(raw)
        if not start <= moment <= end:
            raise ValueError("timestamp outside paired Job coverage interval")
        return moment

    truth = {}
    for row in _rows(receipt, "truth"):
        uid = _identifier(row.get("uid"))
        if uid in truth:
            raise ValueError("duplicate Job UID in creation truth")
        role = row.get("role")
        if role not in ROLES:
            raise ValueError("unsupported Job role in creation truth")
        truth[uid] = (role, _identifier(row.get("name")), within_window(row.get("created_at")))
    if {role for role, _, _ in truth.values()} != set(ROLES):
        raise ValueError("both ephemeral and retained Job truth are required")

    def observe(first, uid, moment):
        uid = _identifier(uid)
        if uid not in truth:
            raise ValueError("observed Job UID absent from isolated run truth")
        if moment < truth[uid][2]:
            raise ValueError("Job observed before recorded creation")
        if uid not in first or moment < first[uid]:
            first[uid] = moment

    periodic = {}
    previous = None
    snapshots = _rows(receipt, "periodic_snapshots")
    if len(snapshots) < 2:
        raise ValueError("at least two complete periodic Job snapshots required")
    for row in snapshots:
        moment = within_window(row.get("observed_at"))
        if row.get("complete") is not True or (previous is not None and moment <= previous):
            raise ValueError("periodic snapshots must be complete and strictly time ordered")
        members = set()
        for member in _list(row, "uids"):
            uid = _identifier(member)
            if uid in members:
                raise ValueError("duplicate member in periodic Job snapshot")
            members.add(uid)
            observe(periodic, uid, moment)
        previous = moment

    watch = {}
    events = _rows(receipt, "watch_events")
    for row in events:
        if row.get("event_type") not in ("ADDED", "MODIFIED", "DELETED"):
            raise ValueError("unsupported Job watch event type")
        observe(watch, row.get("uid"), within_window(row.get("observed_at")))

    groups = {}
    for role in ROLES:
        members = {uid for uid, item in truth.items() if item[0] == role}
        result = {"support": len(members)}
        for method, observations in (("periodic", periodic), ("watch", watch)):
            captured = members.intersection(observations)
            result[method + "_captured"] = len(captured)
            result[method + "_capture_proportion"] = len(captured) / len(members)
            result[method + "_captured_uids"] = sorted(captured)
            result[method + "_missed_uids"] = sorted(members - captured)
        groups[role] = result
    jobs = []
    for uid, (role, name, created) in sorted(truth.items()):
        job = {"uid": uid, "name": name, "role": role}
        for method, observations in (("periodic", periodic), ("watch", watch)):
            first = observations.get(uid)
            job[method + "_first_observed_at"] = first.isoformat() if first else None
            job[method + "_delay_seconds"] = (first - created).total_seconds() if first else None
        jobs.append(job)
    canonical = json.dumps(receipt, ensure_ascii=False, sort_keys=True,
                           separators=(",", ":"), allow_nan=False).encode()
    return {
        "schema_version": "1", "namespace": namespace,
        "canonical_receipt_sha256": hashlib.sha256(canonical).hexdigest(),
        "periodic_snapshot_count": len(snapshots), "watch_event_count": len(events),
        "groups": groups, "jobs": jobs,
        "timing_limit": "Delays subtract the API creation timestamp from each client's acquisition time; "
                        "clock differences and creation timestamp precision affect individual values. "
                        "One deliberately timed interval measures this run only.",
    }


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path, help="paired Job capture JSON receipt")
    args = parser.parse_args()
    try:
        with args.receipt.open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("receipt exceeds 8 MiB")
        report = score(json.loads(data, object_pairs_hook=_unique_fields))
        print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
    except (ValueError, OSError, RecursionError) as error:
        print(error, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
