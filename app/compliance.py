"""Versioned, point-in-time technical questions over a verified S10 evidence bundle."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import re

from app.collectors.trivy import parse_image_ref
from app.models import utc

PASS = 'pass_technical_check'
FAIL = 'fail_technical_check'
MISSING = 'insufficient_evidence'
REVIEW = 'requires_review'
NA = 'not_applicable_with_justification'
AGE = timedelta(days=1)
GROUPS = ('containers', 'initContainers', 'ephemeralContainers')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
CIS = 'CIS_KUBERNETES'
NIST = 'NIST_SP_800_53'
PCI = 'PCI_DSS'
QUALIFIED_POLICY_HASH = 'sha256:705f2343e630f1ccf460ab25c5522972585abffb43f11d23f96eeffa6700a7a8'


@dataclass(frozen=True)
class Mapping:
    framework: str
    control: str
    check: str
    procedure: str
    limit: str
    locator: str


CIS_LIMIT = ('Manual Level 1 check, Master Node profile, Kubernetes 1.35.10. '
             'One fictional Pod specification and individual admission requests establish only the scoped technical condition.')
MAPPINGS = (
    Mapping(CIS, '5.2.2', 'privileged', 'Inspect privileged settings across normal, init and ephemeral containers, scoped restrictions, exceptions and a matching admission denial.', CIS_LIMIT, 'PDF pp. 251–252'),
    Mapping(CIS, '5.2.3', 'hostPID', 'Inspect host PID sharing, scoped restrictions, exceptions and a matching admission denial.', CIS_LIMIT, 'PDF pp. 253–254'),
    Mapping(CIS, '5.2.4', 'hostIPC', 'Inspect host IPC sharing, scoped restrictions, exceptions and a matching admission denial.', CIS_LIMIT, 'PDF pp. 255–256'),
    Mapping(CIS, '5.2.5', 'hostNetwork', 'Inspect host network sharing, scoped restrictions, exceptions and a matching admission denial.', CIS_LIMIT, 'PDF pp. 257–258'),
    Mapping(NIST, 'RA-5', 'scan', 'Check the selected digest against an executed Trivy scan receipt and its database timestamp.', 'Organizational monitoring cadence, risk response and system-wide software coverage require review.', 'OSCAL ra-5'),
    Mapping(NIST, 'SI-2', 'replacement', 'Inspect scoped replacement, remaining references, inventory coverage and the replacement image scan.', 'Vendor timing, change approval, compatibility testing and other assets require review.', 'OSCAL si-2'),
    Mapping(NIST, 'CM-6', 'hostNetwork', 'Compare the selected host-network setting with the versioned restriction and a scoped denial.', 'Baseline approval, other configuration settings and change control require review.', 'OSCAL cm-6'),
    Mapping(NIST, 'AC-6', 'privileged', 'Inspect container privilege settings and a matching admission denial for the selected namespace.', 'Identity privileges, task-specific necessity and other access paths require review.', 'OSCAL ac-6'),
    Mapping(PCI, '6.3.1', 'scan', 'Identify a current digest-bound image scan that contributes to the entity vulnerability inventory.', 'Entity risk ranking, monitored sources and software coverage require reviewer evidence.', 'PDF pp. 147–150, procedures 6.3.1.a–b'),
    Mapping(PCI, '6.3.3', 'replacement', 'Examine replacement, scan and current reference evidence for the selected patch case.', 'CDE applicability, vendor release dates, entity criticality, applicable patches and deadlines require reviewer evidence.', 'PDF pp. 152–153, procedures 6.3.3.a–b'),
    Mapping(PCI, '11.3.1', 'scan', 'Inspect image scan and database freshness as supporting evidence for internal vulnerability scanning.', 'Twelve-month history, CDE coverage, internal network scans, resolution and rescans, cadence and personnel independence require review.', 'PDF pp. 270–271, procedures 11.3.1.a–d'),
)

# These immutable publication identifiers and locators are the reviewed P0 editions.
_PUBLICATIONS = {
    CIS: ('2.1.0', 'https://www.cisecurity.org/benchmark/kubernetes',
          '491849d6ede263ce9397afc89c102e00b9ce586a45c83c969f952df633afc495'),
    NIST: ('Rev. 5 release 5.2.0', 'https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final',
           '1645df6a370dcb931db2e2d5d70c2f77bc89c38499a416c23a70eb2c0e595bcc'),
    PCI: ('4.0.1', 'https://www.pcisecuritystandards.org/document_library/',
          '5e6b9093b84007b973097d20126a3768ea2f0a1d4200255c849b0fb3bf04ebc7'),
}


def _review_id(framework):
    return 'p0-source-review-' + framework.lower()


def sources():
    """Stable release catalog, usable from an installed application without a source checkout."""
    return {
        _review_id(framework): {
            'framework': framework, 'framework_version': edition, 'reference_url': reference,
            'sha256': 'sha256:' + checksum,
            'review_record': 'docs/results/p0-framework-source-review.json',
            'controls': {m.control: m.locator for m in MAPPINGS if m.framework == framework},
        } for framework, (edition, reference, checksum) in _PUBLICATIONS.items()
    }


def _moment(value):
    if isinstance(value, str):
        return datetime.fromisoformat(utc(value))
    if isinstance(value, datetime) and value.utcoffset() is not None:
        return value.astimezone(timezone.utc)
    raise ValueError('timezone-aware UTC assessment time required')


def _fresh(value, cutoff):
    try:
        return timedelta(0) <= cutoff - _moment(value) <= AGE
    except (TypeError, ValueError):
        return False


@dataclass(frozen=True)
class Outcome:
    state: str
    detail: str
    reviewer: str | None = None


class Assessment:
    """Evidence selection for one technical question and one immutable dossier subject."""
    def __init__(self, bundle, cutoff, by_kind):
        self.bundle = bundle
        self.cutoff = cutoff
        self.by_kind = by_kind
        self.refs = []

    def payload(self, kind, *, provenance=None):
        rec = self.by_kind.get(kind)
        if rec is None:
            return {}
        self.refs.append(rec)
        if (not self.bundle['image_digest'] or rec['image_digest'] != self.bundle['image_digest']
                or rec['asset_scope'] != self.bundle['asset_scope']
                or not _fresh(rec['observed_at'], self.cutoff)
                or (provenance and rec['provenance'] not in provenance)):
            return {}
        return rec['payload']

    def scan(self):
        p = self.payload('scan', provenance={'recorded_qualification', 'sqlite_executed_scan'})
        record = self.by_kind.get('scan')
        if record and record['provenance'] == 'recorded_qualification' and not _fresh(p.get('issued_at'), self.cutoff):
            return Outcome(MISSING, 'The selected scan receipt was unavailable at the assessment cutoff.')
        if (p.get('subject_image_digest') == self.bundle['image_digest']
                and p.get('scanner_version') == '0.76.2'
                and DIGEST.fullmatch(str(p.get('scan_result_hash')))
                and isinstance(p.get('evidence_ids'), list)
                and p['scan_result_hash'] in p['evidence_ids']
                and _fresh(p.get('scan_timestamp'), self.cutoff)
                and _fresh(p.get('scanner_db_updated_at'), self.cutoff)):
            return Outcome(PASS, 'Fresh executed scan and scanner database identified for the selected digest.')
        return Outcome(MISSING, 'A current recorded scan with matching subject, report hash and database time is required.')

    def hardening(self, field):
        pod = self.payload('pod')
        coverage = self.payload('coverage')
        cases = self.payload('admission', provenance={'recorded_qualification'})
        if self.bundle['kubernetes_version'] != '1.35.10':
            return Outcome(MISSING, 'This mapping requires the reviewed Kubernetes 1.35.10 profile.')
        meta, spec = pod.get('metadata'), pod.get('spec')
        if (pod.get('apiVersion') != 'v1' or pod.get('kind') != 'Pod'
                or not isinstance(meta, dict) or not _text(meta.get('uid'), 512) or meta.get('namespace') != self.bundle['asset_scope']
                or not isinstance(spec, dict) or not isinstance(spec.get('containers'), list)
                or not spec['containers']):
            return Outcome(MISSING, 'A fresh identified Pod specification in the selected namespace is required.')
        containers = []
        for group in GROUPS:
            entries = spec.get(group, [])
            if not isinstance(entries, list) or not all(isinstance(c, dict) for c in entries):
                return Outcome(MISSING, 'The container inventory is incomplete.')
            containers.extend(entries)
        selected = []
        for container in containers:
            try:
                digest = parse_image_ref(container.get('image'))[2]
            except ValueError:
                continue
            if digest == self.bundle['image_digest']:
                selected.append(container)
        if not selected:
            return Outcome(MISSING, 'The Pod has no positively identified container for the selected digest.')
        if field == 'privileged':
            contexts = [container.get('securityContext', {}) for container in selected]
            values = [context.get(field, False) if isinstance(context, dict) else None for context in contexts]
        else:
            values = [spec.get(field, False)]
        if any(value is True for value in values):
            return Outcome(FAIL, f'The selected fictional Pod requests {field}=true.')
        if len(selected) != len(containers) or any(type(value) is not bool for value in values):
            return Outcome(MISSING, f'The container identities or observed {field} settings are incomplete.')
        if (coverage.get('coverage_gap_ids') != [] or coverage.get('unknown_identities') != []
                or coverage.get('exceptions') != []
                or not isinstance(coverage.get('container_groups'), list)
                or not all(isinstance(g, str) for g in coverage['container_groups'])
                or sorted(coverage['container_groups']) != sorted(GROUPS)
                or coverage.get('policy_id') != 'csle-local-release'
                or coverage.get('policy_version') != '1'
                or coverage.get('policy_hash') != QUALIFIED_POLICY_HASH
                or not isinstance(coverage.get('restricted_fields'), list)
                or not all(isinstance(f, str) for f in coverage['restricted_fields'])
                or field not in coverage['restricted_fields']):
            return Outcome(MISSING, 'Complete scope, versioned restrictions, exception inventory and coverage are required.')
        case_name = {'hostNetwork': 'signed-host-network', 'privileged': 'privileged-signed',
                     'hostIPC': 'signed-host-ipc', 'hostPID': 'signed-host-pid'}[field]
        denial = cases.get(case_name, {})
        if (not isinstance(denial, dict) or denial.get('observed_result') != 'denied' or denial.get('exit_code') != 1
                or not re.fullmatch(r'[0-9a-f]{64}', str(denial.get('response_sha256')))
                or not _fresh(str(denial.get('observed_at')).replace('+00:00', 'Z'), self.cutoff)):
            return Outcome(MISSING, f'The dossier lacks a matching fresh admission denial for {field}.')
        return Outcome(PASS, f'The scoped Pod restricts {field} and the corresponding recorded request was denied.')

    def replacement(self, control):
        p = self.payload('remediation', provenance={'sqlite_lifecycle_assessment'})
        if control == 'SI-2':
            review = self.payload(('scope_review', control))
            if (review.get('control_id') == control and review.get('applicable') is False
                    and _text(review.get('reviewer'), 512) and _text(review.get('justification'), 4096)
                    and 'remediation' not in self.by_kind):
                return Outcome(NA, review['justification'], review['reviewer'])
        scan = self.scan()
        if (not p or not DIGEST.fullmatch(str(p.get('source_assessment_id')))
                or p.get('replacement_digest') != self.bundle['image_digest']
                or not isinstance(p.get('remaining_references'), list)):
            return Outcome(MISSING, 'A fresh replayed lifecycle decision for the selected replacement is required.')
        if p.get('remediation') == 'regressed':
            return Outcome(FAIL, 'The lifecycle engine observed a regression after the earlier scoped verification.')
        if p['remaining_references'] and 'INVENTORY_STALE' not in p.get('reason_codes', []):
            return Outcome(FAIL, 'The replayed decision identifies remaining references to the affected image.')
        if p.get('coverage_gap_ids') != [] or p.get('unknown_observations') != [] or scan.state != PASS:
            return Outcome(MISSING, 'Complete scoped inventory and a current digest-matched replacement scan are required.')
        proof = p.get('verification')
        scan_id = self.by_kind['scan']['payload'].get('source_scan_id')
        if (p.get('remediation') == 'verified_in_scope' and isinstance(proof, dict)
                and isinstance(proof.get('fixed_scan_evidence_ids'), list)
                and DIGEST.fullmatch(str(scan_id)) and scan_id in proof['fixed_scan_evidence_ids']):
            return Outcome(PASS, 'The replayed scoped remediation record references the selected fresh replacement scan.')
        return Outcome(MISSING, 'The available evidence does not establish a verified replacement.')


def _text(value, limit):
    return isinstance(value, str) and bool(value.strip()) and len(value) <= limit


def evaluate(bundle: dict, as_of: datetime) -> list[dict]:
    """Build v1 rows from a scope- and integrity-checked frozen dossier."""
    cutoff = _moment(as_of)
    records = {}
    for record in bundle['records']:
        slot = record['kind']
        if slot == 'scope_review':
            slot = (slot, record['payload'].get('control_id'))
        if slot in records:
            raise ValueError('ambiguous evidence for the same procedure')
        records[slot] = record
    results = []
    for mapping in MAPPINGS:
        context = Assessment(bundle, cutoff, records)
        if mapping.check == 'replacement':
            outcome = context.replacement(mapping.control)
        elif mapping.check == 'scan':
            outcome = context.scan()
        else:
            outcome = context.hardening(mapping.check)
        if mapping.framework == PCI and outcome.state == PASS:
            outcome = Outcome(REVIEW, outcome.detail + ' The entity must review the outstanding organizational facts.')
        edition, url, _ = _PUBLICATIONS[mapping.framework]
        refs = sorted(context.refs, key=lambda r: r['evidence_id'])
        applicability = {NA: 'not_applicable', REVIEW: 'not_determined', MISSING: 'not_determined'}.get(
            outcome.state, 'applicable')
        result = {
            'schema_version': '1', 'framework': mapping.framework, 'framework_version': edition,
            'control_id': mapping.control, 'mapping_version': '1.0.0', 'technical_check_id': mapping.check,
            'technical_procedure': mapping.procedure, 'assessment': outcome.state,
            'applicability': applicability, 'asset_scope': bundle['asset_scope'],
            'observed_at': cutoff.isoformat().replace('+00:00', 'Z'),
            'evidence_ids': [r['evidence_id'] for r in refs],
            'limitations': [mapping.limit, outcome.detail], 'reviewer': outcome.reviewer,
            'reference_url': url, 'source_review_id': _review_id(mapping.framework),
        }
        if outcome.state == NA:
            result['applicability_justification'] = outcome.detail
        results.append(result)
    return results
