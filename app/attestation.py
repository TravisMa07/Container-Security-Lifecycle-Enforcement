"""Local-only Cosign release approvals. The independent verifier never opens the signing key."""
import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import tempfile
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field

from app.collectors.runner import ROOT
from app.collectors.trivy import load_document, parse_image_ref
from app.models import Digest, Identifier, Identifiers, Record, Timestamp, canonical_json, sha256_bytes
from app.release_gate import evaluate_image
from app.release_policy import load_policy
from app.store.db import Store

TYPE = 'https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/attestations/security-assessment/v1'
LIMIT = 1024 * 1024


class TrustProfile(Record):
    schema_version: Literal['1']
    policy_hash: Digest
    public_key: Identifier
    signer_identity: Digest
    max_age_seconds: Annotated[int, Field(ge=1, le=86400)]
    active_assessment_id: Identifier


class Approval(Record):
    schema_version: Literal['1']
    predicate_type: Literal[TYPE]
    subject_image_digest: Digest
    assessment_id: Identifier
    decision: Literal['allow']
    policy_id: Identifier
    policy_version: Identifier
    policy_hash: Digest
    scan_result_hash: Digest
    scanner_version: Identifier
    scan_timestamp: Timestamp
    scanner_db_updated_at: Timestamp
    issued_at: Timestamp
    timestamp: Timestamp
    expires_at: Timestamp
    signer_identity: Digest
    reason_codes: Identifiers
    evidence_ids: Identifiers


def _read(path, limit=LIMIT, private=False):
    with Path(path).open('rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or (private and (info.st_mode & 0o077 or info.st_uid != os.getuid())):
            raise ValueError('expected a regular local file with appropriate permissions')
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError('local approval input exceeds size limit')
    return data


def _context(reference, policy_path, trust_path):
    policy = load_policy(policy_path)
    trust = TrustProfile.model_validate(load_document(_read(trust_path), LIMIT))
    registry, _, _ = parse_image_ref(reference)
    uid = UUID(trust.active_assessment_id)
    if trust.active_assessment_id not in (str(uid), uid.hex):
        raise ValueError('active assessment ID must be a canonical UUID')
    if trust.policy_hash != policy.policy_hash or registry not in policy.allowed_registries:
        raise ValueError('policy or image registry outside authorized profile')
    if not Path(trust.public_key).is_absolute():
        raise ValueError('absolute trust-key path required')
    public = _read(trust.public_key, 65536)
    if sha256_bytes(public) != trust.signer_identity:
        raise ValueError('configured public key fingerprint mismatch')
    return policy, trust, public


def validate_predicate(value, reference, policy, trust, now):
    p = Approval.model_validate(value)
    registry, _, digest = parse_image_ref(reference)
    if (registry not in policy.allowed_registries or p.subject_image_digest != digest
            or p.policy_id != policy.policy_id or p.policy_version != policy.policy_version
            or p.policy_hash != policy.policy_hash or trust.policy_hash != p.policy_hash
            or p.assessment_id != trust.active_assessment_id or p.signer_identity != trust.signer_identity
            or p.scanner_version != policy.scanner_version or p.timestamp != p.issued_at):
        raise ValueError('release approval binding mismatch')
    issued, expires, scan_at, db_at = map(datetime.fromisoformat, (
        p.issued_at, p.expires_at, p.scan_timestamp, p.scanner_db_updated_at))
    if not db_at <= scan_at <= issued <= now < expires:
        raise ValueError('release approval is inactive or has inconsistent timestamps')
    if (expires - issued > timedelta(seconds=trust.max_age_seconds)
            or expires - scan_at > timedelta(seconds=policy.scan_max_age_seconds)
            or expires - db_at > timedelta(seconds=policy.db_max_age_seconds)):
        raise ValueError('release approval exceeds evidence lifetime')

    exceptions = {e.exception_id: e for e in policy.exceptions}
    hashes = [item for item in p.evidence_ids if re.fullmatch(r'sha256:[0-9a-f]{64}', item)]
    exception_ids = [item.removeprefix('exception:') for item in p.evidence_ids if item.startswith('exception:')]
    if (len(hashes) != 4 or p.scan_result_hash not in hashes
            or len(hashes) + len(exception_ids) != len(p.evidence_ids)):
        raise ValueError('release approval evidence is incomplete')
    expected = {'POLICY_SATISFIED'}
    for item in exception_ids:
        e = exceptions.get(item)
        if (e is None or e.image_digest != digest or e.policy_version != policy.policy_version
                or expires > datetime.fromisoformat(e.expires_at)):
            raise ValueError('release exception scope or expiry mismatch')
        expected.add('EXCEPTION_APPLIED')
    if set(p.reason_codes) != expected:
        raise ValueError('unexpected release approval reason codes')
    return p.model_dump()


@contextmanager
def _cosign(public):
    lock = json.loads((ROOT / 'toolchain.lock.json').read_bytes())
    host = platform.system().lower() + '-' + platform.machine().lower()
    binary = ROOT / '.tools/bin/cosign'
    with binary.open('rb') as stream:
        actual = hashlib.file_digest(stream, 'sha256').hexdigest()
    if actual != lock['profiles'].get(host, {}).get('cosign', {}).get('sha256'):
        raise ValueError('Cosign binary differs from the independently pinned local profile')
    with tempfile.TemporaryDirectory(prefix='csle-attest-') as name:
        work = Path(name)
        env = {'HOME': name, 'DOCKER_CONFIG': name, 'COSIGN_PASSWORD': '', 'NO_PROXY': '127.0.0.1,localhost',
               'HTTP_PROXY': 'http://127.0.0.1:1', 'HTTPS_PROXY': 'http://127.0.0.1:1'}
        (work / 'config.json').write_text('{"auths":{}}')
        (work / 'trusted.pub').write_bytes(public)

        def command(label, args):
            # Bound in-memory parsing of registry-controlled Cosign output.
            with tempfile.TemporaryFile() as output:
                try:
                    proc = subprocess.run([binary, *args], cwd=work, env=env, stdin=subprocess.DEVNULL,
                                          stdout=output, stderr=subprocess.DEVNULL, timeout=90)
                except subprocess.TimeoutExpired as error:
                    raise RuntimeError(f'Cosign {label} timed out') from error
                if proc.returncode:
                    raise RuntimeError(f'Cosign {label} failed')
                output.seek(0)
                raw = output.read(16 * LIMIT + 1)
                if len(raw) > 16 * LIMIT:
                    raise ValueError('Cosign output exceeds verification limit')
                return raw

        yield work, command


def _reserve(key_path, assessment_id):
    # A partially attempted publish may already be visible. Never recycle that ID.
    history = Path(key_path).resolve().parent / '.csle-issued'
    history.mkdir(mode=0o700, exist_ok=True)
    with (history / UUID(assessment_id).hex).open('x') as marker:
        marker.write(assessment_id + '\n')


def _format(when):
    return when.isoformat().replace('+00:00', 'Z')


def issue(reference, policy_path, database, trust_path, key_path):
    policy, trust, public = _context(reference, policy_path, trust_path)
    with _cosign(public) as (work, command):
        private = work / 'issuer.key'
        private.touch(mode=0o600)
        private.write_bytes(_read(key_path, 65536, private=True))
        derived = command('key identity', ['public-key', '--key', 'issuer.key'])
        if derived != public:
            raise ValueError('issuer key does not match the configured public key')
        _reserve(key_path, trust.active_assessment_id)
        decision = evaluate_image(reference, policy_path, database)
        if (decision['decision'] != 'allow' or decision['subject'] != reference
                or decision['policy_hash'] != trust.policy_hash):
            raise ValueError('a fresh authorized passing evaluation is required')
        with Store(database) as store:
            scans = [s for item in decision['evidence_ids'] if (s := store.get_scan(item)) is not None]
        if len(scans) != 1 or scans[0]['provenance'] != 'executed_local_trivy':
            raise ValueError('fresh executed scan missing from bound evidence')
        scan = scans[0]
        now = datetime.now(timezone.utc)
        deadlines = [now + timedelta(seconds=trust.max_age_seconds),
                     datetime.fromisoformat(scan['scan_timestamp']) + timedelta(seconds=policy.scan_max_age_seconds),
                     datetime.fromisoformat(scan['scanner_db_updated_at']) + timedelta(seconds=policy.db_max_age_seconds)]
        exceptions = decision['applied_exception_ids']
        deadlines.extend(datetime.fromisoformat(e.expires_at) for e in policy.exceptions if e.exception_id in exceptions)
        predicate = dict(schema_version='1', predicate_type=TYPE, decision='allow',
                         subject_image_digest=parse_image_ref(reference)[2], assessment_id=trust.active_assessment_id,
                         policy_id=policy.policy_id, policy_version=policy.policy_version, policy_hash=policy.policy_hash,
                         scan_result_hash=scan['source_document_hash'], scanner_version=scan['scanner_version'],
                         scan_timestamp=scan['scan_timestamp'], scanner_db_updated_at=scan['scanner_db_updated_at'],
                         issued_at=_format(now), timestamp=_format(now), expires_at=_format(min(deadlines)),
                         signer_identity=trust.signer_identity, reason_codes=decision['reason_codes'],
                         evidence_ids=sorted(decision['evidence_ids'] + ['exception:' + e for e in exceptions]))
        validate_predicate(predicate, reference, policy, trust, now)
        (work / 'predicate.json').write_text(canonical_json(predicate))
        command('config', ['signing-config', 'create', '--no-default-fulcio', '--no-default-oidc',
                           '--no-default-rekor', '--no-default-tsa', '--out', 'signing.json'])
        if _context(reference, policy_path, trust_path) != (policy, trust, public):
            raise ValueError('administrator trust configuration changed during evaluation')
        command('publish', ['attest', '--yes', '--key', 'issuer.key', '--signing-config', 'signing.json',
                            '--type', TYPE, '--predicate', 'predicate.json', '--allow-http-registry', reference])
    observed = verify(reference, policy_path, trust_path)
    if observed != predicate:
        raise ValueError('published release approval differs from the expected predicate')
    return observed


def _select_verified(raw, reference, policy, trust, now):
    name, digest = reference.rsplit('@sha256:', 1)
    matches = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        envelope = load_document(line, LIMIT)
        if not isinstance(envelope, dict) or envelope.get('payloadType') != 'application/vnd.in-toto+json':
            raise ValueError('unexpected verified DSSE envelope')
        payload = envelope.get('payload')
        if not isinstance(payload, str):
            raise ValueError('missing signed release statement')
        statement = load_document(base64.b64decode(payload, validate=True), LIMIT)
        if not isinstance(statement, dict):
            raise ValueError('invalid signed release statement')
        predicate = statement.get('predicate')
        if not isinstance(predicate, dict) or predicate.get('assessment_id') != trust.active_assessment_id:
            continue
        if (statement.get('_type') != 'https://in-toto.io/Statement/v0.1' or statement.get('predicateType') != TYPE
                or statement.get('subject') != [{'name': name, 'digest': {'sha256': digest}}]):
            raise ValueError('verified release subject or type mismatch')
        matches.append(validate_predicate(predicate, reference, policy, trust, now))
    if len(matches) != 1:
        raise ValueError('exactly one current trusted assessment required')
    return matches[0]


def verify(reference, policy_path, trust_path):
    policy, trust, public = _context(reference, policy_path, trust_path)
    with _cosign(public) as (_, command):
        command('local roots', ['trusted-root', 'create', '--out', 'roots.json'])
        raw = command('verify', ['verify-attestation', '--key', 'trusted.pub', '--type', TYPE, '--insecure-ignore-tlog',
                                 '--trusted-root', 'roots.json', '--allow-http-registry', reference])
    if _context(reference, policy_path, trust_path) != (policy, trust, public):
        raise ValueError('administrator trust configuration changed during verification')
    return _select_verified(raw, reference, policy, trust, datetime.now(timezone.utc))
