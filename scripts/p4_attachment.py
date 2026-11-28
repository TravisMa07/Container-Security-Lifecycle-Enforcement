"""P4 direct registry transport qualification with a disposable, evidence-only key."""
import base64
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess
from urllib.parse import urlsplit

from app.collectors.trivy import load_document
from app.models import sha256_bytes
from app.store.registry import RegistryStore

ROOT = Path(__file__).resolve().parents[1]
TYPE = 'https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/attestations/p4-inventory/v1'
LIMIT = 1024 * 1024


def check_statement(raw, image, predicate):
    envelope = load_document(raw, LIMIT)
    if not isinstance(envelope, dict) or envelope.get('payloadType') != 'application/vnd.in-toto+json':
        raise ValueError('unexpected Cosign envelope type')
    statement = load_document(base64.b64decode(envelope['payload'], validate=True), LIMIT)
    name, digest = image.split('@sha256:')
    subject = [{'name': name, 'digest': {'sha256': digest}}]
    if (not isinstance(statement, dict) or statement.get('_type') != 'https://in-toto.io/Statement/v0.1'
            or statement.get('subject') != subject or statement.get('predicateType') != TYPE
            or statement.get('predicate') != predicate):
        raise ValueError('verified attestation differs from the expected subject or predicate')
    return statement


def evidence_predicate(image, receipt, scan, lock, tools):
    pin = lock['images']['p3_patched']
    digest = pin['linux_arm64_digest']
    registry = receipt['registry_url']
    if not re.fullmatch(r'http://127\.0\.0\.1:[1-9][0-9]{0,4}', registry) or not urlsplit(registry).port:
        raise ValueError('fresh fixture must use the explicit IPv4 loopback backing registry')
    expected = registry.removeprefix('http://') + '/000000000000/us-east-1/csle-p4/demo@' + digest
    resolution = receipt['resolution']
    if (image != expected or receipt['provenance'] != 'emulated_aws_ecr' or receipt['requested_digest'] != digest
            or scan['provenance'] != 'executed_local_trivy' or scan['image']['source_reference'] != image
            or scan['image']['manifest_digest'] != digest or scan['resolution'] != resolution
            or resolution['endpoint'] != registry or resolution['requested_reference'] != image
            or resolution['manifest_digest'] != digest or resolution['config_digest'] != pin['config_digest']
            or scan['execution']['executable_hash'] != tools['trivy']['executable_sha256']
            or scan['scanner_version'] != tools['trivy']['version'].removeprefix('v')):
        raise ValueError('direct attachment requires the executed, digest-bound local fixture')
    return {'purpose': 'p4-registry-transport-evidence', 'image_digest': digest, 'receipt_id': receipt['receipt_id'],
            'scan_id': scan['scan_id'], 'report_hash': scan['source_document_hash'],
            'scanner_db_hash': scan['execution']['db_content_hash']}


def verify_attachment(run: Path, image: str, receipt: dict, scan: dict) -> dict:
    """Publish directly to the fresh registry and verify using its immutable subject URL."""
    run = run.resolve()
    if not (run / 'evidence.sqlite3').is_file():
        raise ValueError('expected the current qualification database')
    with RegistryStore(run / 'evidence.sqlite3') as store:
        if store.get_scan(scan['scan_id']) != scan or receipt not in store.list_receipts():
            raise ValueError('scan and receipt must match the current run database')

    lock = json.loads((ROOT / 'toolchain.lock.json').read_text())
    tools = lock['profiles'][platform.system().lower() + '-' + platform.machine().lower()]
    predicate = evidence_predicate(image, receipt, scan, lock, tools)
    binary = ROOT / '.tools/bin/cosign'
    with binary.open('rb') as stream:
        binary_hash = hashlib.file_digest(stream, 'sha256').hexdigest()
    if binary_hash != tools['cosign']['sha256']:
        raise ValueError('Cosign binary differs from the independent tool pin')

    work = run / 'attachment'
    work.mkdir(mode=0o700)
    # A clean config and home exclude ambient registry helpers, identities and Sigstore settings.
    # An unreachable proxy prevents unintended non-loopback service requests.
    env = {'HOME': str(work), 'DOCKER_CONFIG': str(work), 'COSIGN_PASSWORD': '',
           'HTTP_PROXY': 'http://127.0.0.1:1', 'HTTPS_PROXY': 'http://127.0.0.1:1', 'NO_PROXY': '127.0.0.1'}
    (work / 'config.json').write_text('{"auths":{}}')

    def command(name, args, require_success=True):
        proc = subprocess.run([binary, *args], cwd=work, env=env, capture_output=True, timeout=90)
        (work / (name + '.stdout')).write_bytes(proc.stdout)
        (work / (name + '.stderr')).write_bytes(proc.stderr)
        if require_success and proc.returncode:
            raise RuntimeError(f'Cosign {name} failed; inspect the private run stderr')
        return proc

    for key in ('trusted', 'other'):
        command('key-' + key, ['generate-key-pair', '--output-key-prefix', key])
        (work / (key + '.key')).chmod(0o600)
    command('config', ['signing-config', 'create', '--no-default-fulcio', '--no-default-oidc',
                        '--no-default-rekor', '--no-default-tsa', '--out', 'signing.json'])
    command('roots', ['trusted-root', 'create', '--out', 'roots.json'])
    (work / 'predicate.json').write_text(json.dumps(predicate, sort_keys=True))
    command('publish', ['attest', '--yes', '--key', 'trusted.key', '--signing-config', 'signing.json',
                        '--predicate', 'predicate.json', '--type', TYPE, '--allow-http-registry', image])
    def verify(key, name, require_success=True):
        return command(name, ['verify-attestation', '--key', key, '--type', TYPE, '--insecure-ignore-tlog',
                              '--trusted-root', 'roots.json', '--allow-http-registry', image], require_success)

    statement = check_statement(verify('trusted.pub', 'verify').stdout, image, predicate)
    negative = verify('other.pub', 'wrong-key', False)
    if negative.returncode <= 0 or not any(reason in negative.stderr.lower() for reason in
            (b'invalid signature', b'verifying signature', b'no matching attestations', b'key mismatch',
             b'public key', b'signature verification failed', b'no matching signatures')):
        raise RuntimeError('Cosign wrong-key control lacked the expected verification failure')
    check_statement(verify('trusted.pub', 'verify-again').stdout, image, predicate)
    return {'transport': 'direct_floci_backing_registry', 'cosign_sha256': 'sha256:' + binary_hash,
            'subject': statement['subject'], 'predicate_type': TYPE, 'predicate': predicate,
            'verifier_public_key_hash': sha256_bytes((work / 'trusted.pub').read_bytes()),
            'wrong_key_exit': negative.returncode, 'verified_again_after_wrong_key': True}
