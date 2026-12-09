"""Project one replay-checked P3 decision into the bounded reporting dossier."""

from app.models import canonical_json, sha256_bytes
from app.store.assessments import read_assessment


def assessment_envelope(connection, assessment_id, scope, image_digest):
    assessment = read_assessment(connection, assessment_id)
    if assessment is None:
        raise ValueError('referenced lifecycle assessment not found')
    state = assessment['state']
    if (not image_digest or assessment['replacement_digest'] != image_digest
            or state['inventory_scope'] != scope):
        raise ValueError('lifecycle assessment differs from report scope or replacement digest')
    links = assessment['links']
    payload = {
        'source_assessment_id': assessment_id,
        'engine_version': assessment['engine_version'],
        'facts_hash': assessment['facts_hash'],
        'finding_id': assessment['finding_id'],
        'original_digest': assessment['image_digest'],
        'replacement_digest': image_digest,
        'remediation': state['remediation'],
        'coverage_gap_ids': state['coverage_gap_ids'],
        'remaining_references': sorted(set(links['running'] + links['configured'])),
        'unknown_observations': links['unknown'],
        'verification': state.get('verification'),
        'regression_of': assessment['regression_of'],
        'reason_codes': state['reason_codes'],
    }
    record = {
        'evidence_id': assessment_id, 'kind': 'remediation', 'asset_scope': scope,
        'image_digest': image_digest, 'observed_at': state['assessment_at'],
        'provenance': 'sqlite_lifecycle_assessment', 'payload': payload,
    }
    return dict(record, sha256=sha256_bytes(canonical_json(record).encode()))
