"""Run the local release gate against new, independent scanner evidence."""
from datetime import datetime, timezone
import http.client
import json
import platform
import urllib.error

from app.collectors.runner import ROOT, ScannerError, execute_scan
from app.collectors.trivy import load_document, parse_image_ref
from app.engine.release import evaluate
from app.release_policy import load_policy
from app.store.db import Store


def evaluate_image(reference, policy_path, database):
    policy = load_policy(policy_path)
    registry, _, _ = parse_image_ref(reference)
    host = platform.system().lower() + '-' + platform.machine().lower()
    pins = json.loads((ROOT / 'toolchain.lock.json').read_bytes())['profiles']
    scanner_pin = pins.get(host, {}).get('trivy', {}).get('executable_sha256')
    scan = report = None
    if registry in policy.allowed_registries and scanner_pin:
        try:
            evidence = execute_scan(reference, 'http://' + registry, 'linux/arm64')
        except (ScannerError, ValueError, OSError, urllib.error.URLError, http.client.HTTPException):
            # A failed acquisition never falls back to an earlier/imported scan.
            evidence = None
        if evidence is not None:
            parsed, raw, metadata, resolution, execution = evidence
            with Store(database) as store:
                saved = store.save_scan(parsed, raw, metadata, provenance='executed_local_trivy',
                                        resolution=resolution, execution=execution)
                scan = store.get_scan(saved['scan_id'])
                report = load_document(store._read_document(scan['source_document_hash']), 20 * 1024 * 1024)
    now = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
    return evaluate(policy, reference, scan, report, scanner_pin, now)
