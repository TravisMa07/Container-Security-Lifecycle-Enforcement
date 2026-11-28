"""Pure local release decisions. The caller supplies a freshly executed, hash-checked scan."""
from types import SimpleNamespace

from app.collectors.trivy import parse_image_ref
from app.engine.lifecycle import _scan_reasons, instant
from app.models import canonical_json, sha256_bytes


def _coverage(report):
    """Require the full Alpine package inventory of the supported fixtures."""
    os = report.get('Metadata', {}).get('OS')
    if (not isinstance(os, dict) or os.get('Family') != 'alpine' or not os.get('Name')
            or os.get('EOSL', False) is not False):
        return False
    results = report.get('Results')
    if not isinstance(results, list) or not results:
        return False
    for target in results:
        if (not isinstance(target, dict) or target.get('Class') != 'os-pkgs'
                or target.get('Type') != 'alpine' or not target.get('Target')):
            return False
        packages = target.get('Packages')
        if not isinstance(packages, list) or not packages:
            return False
        if any(not isinstance(pkg, dict) or not all(isinstance(pkg.get(k), str) and pkg[k].strip()
               for k in ('Name', 'Version')) for pkg in packages):
            return False
    return True


def _severity_map(report, digest):
    """Reconcile all reported identities and severities before considering exceptions."""
    findings = {}
    for target in report['Results']:
        rows = target.get('Vulnerabilities')
        if rows is None:
            continue
        if not isinstance(rows, list):
            raise ValueError('invalid vulnerability rows')
        for row in rows:
            identity = ['trivy', digest, target['Target'], target['Type'], row.get('PkgPath') or None,
                        row['PkgName'], row['InstalledVersion'], row['VulnerabilityID']]
            finding_id = sha256_bytes(canonical_json(identity).encode())
            severity = row.get('Severity') or 'UNKNOWN'
            if findings.setdefault(finding_id, severity) != severity:
                raise ValueError('conflicting raw vulnerability')
    return findings


def evaluate(policy, reference, scan, report, trusted_scanner_hash, at):
    """Evaluate an immutable subject at a UTC instant with a validated ReleasePolicy."""
    registry, repository, digest = parse_image_ref(reference)
    now = instant(at)
    evidence = set()

    def outcome(decision, reasons, exceptions=()):
        return {'decision': decision, 'reason_codes': sorted(reasons), 'evidence_ids': sorted(evidence),
                'applied_exception_ids': sorted(exceptions), 'policy_hash': policy.policy_hash,
                'policy_id': policy.policy_id, 'policy_version': policy.policy_version,
                'subject': reference, 'evaluated_at': at}

    if registry not in policy.allowed_registries:
        return outcome('deny', ['REGISTRY_NOT_ALLOWED'])
    if scan is None or report is None:
        return outcome('review_required', ['SCAN_UNAVAILABLE'])

    trust = SimpleNamespace(trusted_scanner_hashes=[trusted_scanner_hash] if trusted_scanner_hash else [],
                            assessment_at=at, scan_max_age_seconds=policy.scan_max_age_seconds,
                            db_max_age_seconds=policy.db_max_age_seconds)
    reasons = _scan_reasons(dict(scan, report=report), trust)
    try:
        source = scan['image']
        resolved = scan['resolution']
        if (scan['scanner_version'] != policy.scanner_version or source['source_reference'] != reference
                or source['registry'] != registry or source['repository'] != repository
                or source['manifest_digest'] != digest or resolved['requested_reference'] != reference
                or resolved['endpoint'] != 'http://' + registry or resolved['index_digest'] is not None
                or resolved['method'] != 'verified_oci_manifest_and_config_bytes'):
            reasons.add('TRUSTED_SCAN_REQUIRED')
        evidence.update((scan['scan_id'], scan['source_document_hash'], scan['db_document_hash'],
                         scan['execution']['db_content_hash']))
        for field, limit, reason in [('scan_timestamp', policy.scan_max_age_seconds, 'SCAN_STALE'),
                                     ('scanner_db_updated_at', policy.db_max_age_seconds, 'DB_STALE')]:
            if (now - instant(scan[field])).total_seconds() >= limit:
                reasons.add(reason)
    except (KeyError, ValueError, TypeError):
        reasons.add('TRUSTED_SCAN_REQUIRED')
    if reasons:
        # Imported scans can lack execution/DB evidence.
        evidence.discard(None)
        return outcome('review_required', reasons)

    if not _coverage(report):
        return outcome('review_required', ['PACKAGE_COVERAGE_INCOMPLETE'])
    try:
        raw = _severity_map(report, digest)
        findings = {f['finding_id']: f['severity'] for f in scan['findings']}
        if findings != raw or len(findings) != len(scan['findings']):
            return outcome('review_required', ['FINDING_EVIDENCE_MISMATCH'])
    except (AttributeError, KeyError, ValueError, TypeError):
        return outcome('review_required', ['FINDING_EVIDENCE_MISMATCH'])

    if any(severity not in ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') for severity in findings.values()):
        return outcome('review_required', ['UNKNOWN_SEVERITY'])
    exceptions = {item.finding_id: item.exception_id for item in policy.exceptions
                  if item.image_digest == digest and item.policy_version == policy.policy_version
                  and instant(item.expires_at) > now}
    blocked = {key for key, severity in findings.items() if severity in policy.blocked_severities}
    applied = [exceptions[key] for key in blocked.intersection(exceptions)]
    reasons = {'EXCEPTION_APPLIED'} if applied else set()
    if blocked.difference(exceptions):
        return outcome('deny', reasons | {'BLOCKED_SEVERITY'}, applied)
    return outcome('allow', reasons | {'POLICY_SATISFIED'}, applied)
