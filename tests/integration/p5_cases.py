"""Isolated invalid-evidence fixtures for the opt-in P5 admission suite."""
import base64
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json

from p0_ecr import fetch
from p0_oci import digest, publish_bundle, put_manifest, upload_blob


def clone_fixture(target_base, source_path, pinned):
    """Copy only pinned local fixture bytes into the run's new repository."""
    source = 'http://127.0.0.1:15120/v2/' + source_path
    raw, _ = fetch(source + '/manifests/' + pinned)
    assert digest(raw) == pinned
    manifest = json.loads(raw)
    for desc in [manifest['config'], *manifest['layers']]:
        data, _ = fetch(source + '/blobs/' + desc['digest'])
        assert len(data) == desc['size'] and digest(data) == desc['digest']
        assert upload_blob(target_base, data) == desc['digest']
    put_manifest(target_base, pinned, raw, manifest['mediaType'])
    return raw


def prepare_case(lab, case, baseline, key, wrong_key):
    """Give every negative a new repository with no earlier valid attachment."""
    from app.attestation import TYPE
    repo, host, node, base, subject = lab.fixture(case)
    candidate = deepcopy(baseline)
    if case == 'unsigned':
        return host, node
    signing_ref = host
    if case == 'wrong-subject':
        other = lab.images['demo']['linux_arm64_digest']
        clone_fixture(base, '000000000000/us-east-1/csle-p0/demo', other)
        signing_ref = repo + '@' + other
    old = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat().replace('+00:00', 'Z')
    if case == 'stale-scan':
        candidate['scan_timestamp'] = old
    elif case == 'stale-db':
        candidate['scanner_db_updated_at'] = old
    elif case == 'missing-scan':
        del candidate['scan_timestamp']
    elif case == 'missing-db':
        del candidate['scanner_db_updated_at']
    elif case == 'malformed-scan':
        candidate['scan_result_hash'] = 'invalid'
    elif case == 'stale-policy':
        candidate['policy_version'] = 'retired-version'
    pred = lab.run / (case + '-fixture-predicate.json')
    pred.write_text(json.dumps(candidate))
    path = lab.run / (case + '-fixture-bundle.json')
    signer = wrong_key if case == 'wrong-key' else key
    lab.cosign('attest', '--yes', '--no-upload', '--key', signer, '--signing-config', lab.run/'signing.json',
               '--predicate', pred, '--type', TYPE, '--bundle', path, '--allow-http-registry', signing_ref)
    bundle = json.loads(path.read_bytes())
    lab.cosign('verify-blob-attestation', '--key', signer.with_suffix('.pub'), '--bundle', path,
               '--type', TYPE, '--insecure-ignore-tlog', '--trusted-root', lab.run/'roots.json',
               '--digest', signing_ref.rsplit(':', 1)[1], '--digestAlg', 'sha256')
    if case == 'modified-content':
        dsse = bundle['dsseEnvelope']
        statement = json.loads(base64.b64decode(dsse['payload'], validate=True))
        statement['predicate']['reason_codes'].append('UNSIGNED_CHANGE')
        dsse['payload'] = base64.b64encode(json.dumps(statement).encode()).decode()
    elif case == 'modified-signature':
        sig = bundle['dsseEnvelope']['signatures'][0]
        data = bytearray(base64.b64decode(sig['sig'], validate=True))
        data[-1] ^= 1
        sig['sig'] = base64.b64encode(data).decode()
    artifact = publish_bundle(base, bundle, subject, case, TYPE)
    (lab.run / (case + '-artifact.json')).write_text(json.dumps(artifact))
    return host, node
