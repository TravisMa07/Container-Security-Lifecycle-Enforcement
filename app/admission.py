"""Render fail-closed policies for one approved image in one local P5 namespace."""
import json
import re

from app.attestation import TYPE
from app.collectors.trivy import parse_image_ref
from app.models import sha256_bytes
from app.release_policy import ReleasePolicy


def _match(namespace):
    # This name label is supplied and protected by Kubernetes.
    return {'namespaceSelector': {'matchLabels': {'kubernetes.io/metadata.name': namespace}},
            'resourceRules': [{'apiGroups': [''], 'apiVersions': ['v1'], 'operations': ['CREATE', 'UPDATE'],
                               'resources': ['pods', 'pods/ephemeralcontainers'], 'scope': 'Namespaced'}]}


def _hardening(namespace, image):
    spec = 'object.spec'
    containers = ['object.spec.containers', 'object.spec.?initContainers.orValue([])',
                  'object.spec.?ephemeralContainers.orValue([])']
    # Keep Container and EphemeralContainer lists separate in typed native CEL.
    def every(condition):
        return ' && '.join(f'{group}.all(c, {condition})' for group in containers)

    security = 'c.?securityContext'
    pod_security = spec + '.?securityContext'
    checks = {
        'image reference': every('c.image == ' + json.dumps(image)),
        'host namespaces': ' && '.join(f'!{spec}.?{field}.orValue(false)' for field in
                                      ('hostNetwork', 'hostPID', 'hostIPC')),
        'hostPath': spec + '.?volumes.orValue([]).all(v, !has(v.hostPath))',
        'privileged': every('!' + security + '.?privileged.orValue(false)'),
        'privilege escalation': every('!' + security + '.?allowPrivilegeEscalation.orValue(true)'),
        'nonroot': every(security + '.?runAsNonRoot.orValue(' + pod_security +
                         '.?runAsNonRoot.orValue(false)) && ' + security + '.?runAsUser.orValue(' +
                         pod_security + '.?runAsUser.orValue(1)) > 0'),
        'capabilities': every('"ALL" in ' + security + '.?capabilities.?drop.orValue([]) && ' +
                              security + '.?capabilities.?add.orValue([]).size() == 0'),
    }
    name = namespace + '-hardening'
    api_version = 'admissionregistration.k8s.io/v1'
    policy = {'apiVersion': api_version, 'kind': 'ValidatingAdmissionPolicy', 'metadata': {'name': name},
              'spec': {'failurePolicy': 'Fail', 'matchConstraints': _match(namespace),
                       'validations': [{'expression': expression, 'message': 'P5 reject: ' + reason}
                                       for reason, expression in checks.items()]}}
    binding = {'apiVersion': api_version, 'kind': 'ValidatingAdmissionPolicyBinding',
               'metadata': {'name': name},
               'spec': {'policyName': name, 'validationActions': ['Deny']}}
    return policy, binding


def render(namespace, node_reference, public_pem, policy: ReleasePolicy, trust, predicate):
    """Render for a policy-admin's verified predicate and independent trust profile."""
    if not isinstance(namespace, str) or len(namespace) > 63 or not re.fullmatch(
            r'csle-p5-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', namespace):
        raise ValueError('explicit project P5 namespace required')
    _, _, digest = parse_image_ref(node_reference)
    signer = sha256_bytes(public_pem.encode())
    expected = {'schema_version': '1', 'predicate_type': TYPE, 'decision': 'allow',
                'subject_image_digest': digest, 'signer_identity': signer, 'policy_hash': policy.policy_hash,
                'policy_id': policy.policy_id, 'policy_version': policy.policy_version,
                'scanner_version': policy.scanner_version, 'assessment_id': trust['active_assessment_id']}
    if (trust['signer_identity'] != signer or trust['policy_hash'] != policy.policy_hash or
            not trust['active_assessment_id'] or any(predicate.get(k) != v for k, v in expected.items())):
        raise ValueError('predicate, permitted subject or active policy differs from admin trust')
    lifetime = trust['max_age_seconds']
    if type(lifetime) is not int or not 1 <= lifetime <= 86400:
        raise ValueError('invalid approval lifetime')

    # The extractor may see older attachments on the same immutable image.
    # Pin the exact independently verified approval as well as requiring its signature.
    payload = 'extractPayload(image, attestations.assessment).predicate'
    keys = set(expected) | {'scan_result_hash', 'scan_timestamp', 'scanner_db_updated_at', 'issued_at',
                            'timestamp', 'expires_at', 'reason_codes', 'evidence_ids'}
    if predicate.keys() != keys or predicate['timestamp'] != predicate['issued_at']:
        raise ValueError('invalid release predicate shape or issuance timestamp')
    literal = [f'{payload}.{key} == {json.dumps(predicate[key])}' for key in sorted(keys)]
    # Size plus per-field equality rules out omitted or additional signed fields.
    exact = ' && '.join([f'{payload}.size() == {len(keys)}', *literal])
    images = '(images.containers + images.initContainers + images.ephemeralContainers)'
    crypto = 'verifyAttestationSignatures(image, attestations.assessment, [attestors.trusted]) > 0'

    def fresh(field, seconds):
        stamp = f'timestamp({payload}.{field})'
        return f'{json.dumps(field)} in {payload} && {stamp} <= time.now() && time.now() - {stamp} < duration("{seconds}s")'

    conditions = {
        'image reference': 'image == ' + json.dumps(node_reference),
        'signature': crypto,
        'expiry': crypto + f' && time.now() < timestamp({payload}.expires_at)',
        'issue time': crypto + ' && ' + fresh('issued_at', lifetime),
        'scan freshness': crypto + ' && ' + fresh('scan_timestamp', policy.scan_max_age_seconds),
        'DB freshness': crypto + ' && ' + fresh('scanner_db_updated_at', policy.db_max_age_seconds),
        'approval': crypto + ' && ' + exact,
    }
    verify = {
        'apiVersion': 'policies.kyverno.io/v1', 'kind': 'ImageValidatingPolicy',
        'metadata': {'name': namespace + '-images'},
        'spec': {
            'validationActions': ['Deny'], 'failurePolicy': 'Fail',
            'evaluation': {'background': {'enabled': False}}, 'matchConstraints': _match(namespace),
            'credentials': {'allowInsecureRegistry': True, 'providers': []},
            'validationConfigurations': {'mutateDigest': False, 'verifyDigest': True, 'required': True},
            'attestors': [{'name': 'trusted', 'cosign': {'key': {'data': public_pem},
                          'ctlog': {'insecureIgnoreTlog': True, 'insecureIgnoreSCT': True}}}],
            'attestations': [{'name': 'assessment', 'intoto': {'type': TYPE}}],
            'validations': [{'expression': f'images.containers.size() > 0 && {images}.all(image, {expr})',
                             'message': 'P5 reject: ' + reason} for reason, expr in conditions.items()],
        },
    }
    return [verify, *_hardening(namespace, node_reference)]
