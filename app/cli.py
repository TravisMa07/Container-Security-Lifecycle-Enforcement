"""Small JSON CLI. Imports are evidence, never authorization to sign."""
import argparse
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import urllib.error

from pydantic import ValidationError

from app.collectors.runner import execute_scan, ScannerError, verified_scanner
from app.collectors.trivy import parse_report
from app.store.db import Store


class ArgumentsError(ValueError):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ArgumentsError(message)


def arguments():
    parser = Parser(prog='csle', description=__doc__)
    parser.add_argument('--db', default='.local/csle.sqlite3', help='local SQLite evidence path')
    commands = parser.add_subparsers(dest='command', required=True, parser_class=Parser)
    compliance = commands.add_parser('compliance', help='report scoped technical evidence')
    report = compliance.add_subparsers(dest='operation', required=True, parser_class=Parser).add_parser(
        'report', help='assess a frozen evidence bundle at an explicit UTC cutoff')
    report.add_argument('--db', default=argparse.SUPPRESS, help='local SQLite evidence path')
    report.add_argument('--bundle', type=Path, required=True)
    report.add_argument('--as-of', required=True, help='UTC assessment time ending in Z')
    report.add_argument('--format', choices=('json', 'html'), default='json')
    database = commands.add_parser('db', help='initialize/validate migrations')
    database.add_subparsers(dest='operation', required=True, parser_class=Parser).add_parser('init')
    policy = commands.add_parser('policy', help='evaluate a versioned release policy')
    policy_ops = policy.add_subparsers(dest='operation', required=True, parser_class=Parser)
    evaluation = policy_ops.add_parser('evaluate')
    targets = evaluation.add_subparsers(dest='target', required=True, parser_class=Parser)
    image_gate = targets.add_parser('image', help='execute a fresh scan for a digest-qualified image')
    image_gate.add_argument('reference')
    image_gate.add_argument('--policy', type=Path, required=True)
    attest = commands.add_parser('attest', help='issue or independently verify a local release attestation')
    attestation_ops = attest.add_subparsers(dest='operation', required=True, parser_class=Parser)
    issue = attestation_ops.add_parser('issue', help='rescan and sign an approved immutable image')
    issue.add_argument('--local-dev-key', type=Path, required=True)
    verify = attestation_ops.add_parser('verify', help='verify an attachment against administrator trust')
    admission = commands.add_parser('admission', help='prepare protected namespace configuration')
    rendering = admission.add_subparsers(dest='operation', required=True, parser_class=Parser).add_parser('render')
    rendering.add_argument('--namespace', required=True)
    rendering.add_argument('--node-image', required=True, help='same repository and digest as seen by the node')
    for action in (issue, verify, rendering):
        action.add_argument('reference', help='local registry/repository@sha256:manifest')
        action.add_argument('--policy', type=Path, required=True)
        action.add_argument('--trust', type=Path, required=True, help='operator-controlled local trust profile')
    scan = commands.add_parser('scan', help='import untrusted reports or execute pinned Trivy')
    scans = scan.add_subparsers(dest='operation', required=True, parser_class=Parser)
    imported = scans.add_parser('import', help='import a report; does not establish executed provenance')
    imported.add_argument('report', type=Path)
    imported.add_argument('--image', required=True, help='repository@sha256:selected-manifest')
    imported.add_argument('--scanner-version')
    imported.add_argument('--db-metadata', type=Path)
    image = scans.add_parser('image', help='scan digest through explicit loopback OCI registry')
    image.add_argument('reference')
    image.add_argument('--registry-url', required=True, help='http://loopback-host:port')
    image.add_argument('--platform', default='linux/arm64')
    image.add_argument('--cache-dir', type=Path)
    image.add_argument('--reuse-within-seconds', type=int, help='reuse verified inventory evidence for up to 86400 seconds')
    registry = commands.add_parser('registry', help='observe digest-bound Floci ECR metadata and OCI identity')
    registry_ops = registry.add_subparsers(dest='operation', required=True, parser_class=Parser)
    sync = registry_ops.add_parser('sync', help='verify one local repository and digest')
    sync.add_argument('--provider', choices=['floci-ecr'], required=True)
    for name in ('api-url', 'registry-url', 'repository', 'digest'):
        sync.add_argument('--' + name, required=True)
    sync.add_argument('--platform', default='linux/arm64')
    registry_ops.add_parser('list', help='read immutable registry observations')
    listing = commands.add_parser('scans', help='query immutable scan evidence')
    listing_ops = listing.add_subparsers(dest='operation', required=True, parser_class=Parser)
    listing_ops.add_parser('list')
    listing_ops.add_parser('show').add_argument('scan_id')
    findings = commands.add_parser('findings', help='query normalized vulnerabilities, without lifecycle verdicts')
    finding_ops = findings.add_subparsers(dest='operation', required=True, parser_class=Parser)
    finding_ops.add_parser('list')
    finding_ops.add_parser('explain').add_argument('finding_id')
    inventory = commands.add_parser('inventory', help='namespaced Kubernetes history and coverage')
    inventory_ops = inventory.add_subparsers(dest='operation', required=True, parser_class=Parser)
    collect = inventory_ops.add_parser('collect', help='read-only local list/watch; explicit CA/token required')
    for name in ('cluster', 'namespace', 'server', 'ca', 'token-file'):
        collect.add_argument('--' + name, required=True)
    collect.add_argument('--duration', type=float)
    collect.add_argument('--reconcile-seconds', type=int, default=30)
    collect.add_argument('--watch-seconds', type=int, default=5)
    for operation in ('workloads', 'observations', 'events', 'snapshots', 'gaps'):
        query = inventory_ops.add_parser(operation)
        query.add_argument('--cluster', required=True)
        query.add_argument('--namespace')
    def assessment_options(command):
        command.add_argument('finding_id')
        command.add_argument('--cluster', required=True)
        command.add_argument('--namespace', action='append', required=True)
        command.add_argument('--replacement')
        command.add_argument('--at')
        command.add_argument('--inventory-max-age-seconds', type=int, default=30)
        command.add_argument('--scan-max-age-seconds', type=int, default=86400)
        command.add_argument('--db-max-age-seconds', type=int, default=86400)
    assessment_options(finding_ops.add_parser('assess', help='derive evidence-bound lifecycle state'))
    remediation = commands.add_parser('remediation', help='verify an explicit scoped replacement')
    remediation_ops = remediation.add_subparsers(dest='operation', required=True, parser_class=Parser)
    verify = remediation_ops.add_parser('verify')
    assessment_options(verify)
    lifecycle = commands.add_parser('lifecycle', help='query immutable lifecycle assessments')
    lifecycle.add_subparsers(dest='operation', required=True, parser_class=Parser).add_parser('image').add_argument('digest')
    assessments = commands.add_parser('assessments', help='inspect a persisted assessment')
    assessments.add_subparsers(dest='operation', required=True, parser_class=Parser).add_parser('show').add_argument('assessment_id')
    commands.add_parser('doctor', help='read-only scanner/platform prerequisite verification')
    return parser


def read_bounded(path, limit):
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('input exceeds byte limit')
    return raw


def main(argv=None):
    try:
        args = arguments().parse_args(argv)
        exit_code = 0
        if args.command == 'compliance':
            from app.compliance_report import build_report, render_html
            result = build_report(args.db, args.bundle, args.as_of)
            if args.format == 'html':
                print(render_html(result))
                return 0
        elif args.command == 'policy':
            from app.release_gate import evaluate_image
            result = evaluate_image(args.reference, args.policy, args.db)
            if result['decision'] != 'allow':
                exit_code = 1
        elif args.command == 'attest':
            from app.attestation import issue, verify
            if args.operation == 'issue':
                result = issue(args.reference, args.policy, args.db, args.trust, args.local_dev_key)
            else:
                result = verify(args.reference, args.policy, args.trust)
        elif args.command == 'admission':
            from app.admission import render
            from app.attestation import verify
            from app.collectors.trivy import load_document, parse_image_ref
            from app.release_policy import load_policy
            if parse_image_ref(args.reference)[1:] != parse_image_ref(args.node_image)[1:]:
                raise ValueError('node image must retain verified repository and manifest digest')
            predicate = verify(args.reference, args.policy, args.trust)
            trust = load_document(read_bounded(args.trust, 65536), 65536)
            pem = read_bounded(Path(trust['public_key']), 16384).decode('ascii')
            manifests = render(args.namespace, args.node_image, pem, load_policy(args.policy), trust, predicate)
            result = {'apiVersion': 'v1', 'kind': 'List', 'items': manifests}
        elif args.command == 'doctor':
            binary, version, digest = verified_scanner()
            result = {'scanner': 'trivy', 'version': version, 'executable_hash': digest,
                      'path': str(binary), 'integration_qualified': False}
        elif args.command in ('remediation', 'lifecycle', 'assessments') or (args.command == 'findings' and args.operation == 'assess'):
            from app.store.assessments import AssessmentStore
            if args.command == 'remediation' and not args.replacement:
                raise ValueError('explicit replacement digest required')
            with AssessmentStore(args.db) as store:
                if args.command == 'lifecycle':
                    result = store.list_assessments(args.digest)
                elif args.command == 'assessments':
                    result = store.get_assessment(args.assessment_id)
                    if result is None:
                        raise ValueError('assessment not found')
                else:
                    result = store.assess(args.finding_id, args.cluster, args.namespace, args.replacement, args.at,
                                          args.inventory_max_age_seconds, args.scan_max_age_seconds, args.db_max_age_seconds)
        elif args.command == 'registry':
            from app.store.registry import RegistryStore
            if args.operation == 'sync':
                from app.collectors.floci_ecr import sync_image
                receipt = sync_image(args.api_url, args.registry_url, args.repository,
                                     args.digest, args.platform)
                with RegistryStore(args.db) as store:
                    result = store.save_receipt(receipt)
            else:
                with RegistryStore(args.db) as store:
                    result = store.list_receipts()
        elif args.command == 'inventory':
            from app.store.inventory import InventoryStore
            if args.operation == 'collect':
                from app.collectors.kubernetes import KubeAPI
                from app.collectors.lifecycle import Collector
                api = KubeAPI(args.server, args.ca, args.token_file, args.namespace)
                result = Collector(api, args.db, args.cluster, args.namespace,
                                   args.reconcile_seconds, args.watch_seconds).run(args.duration)
                if result['errors']:
                    raise RuntimeError('collection encountered gaps; inspect inventory gaps')
            else:
                with InventoryStore(args.db) as store:
                    method = store.current if args.operation == 'workloads' else getattr(store, args.operation)
                    result = method(args.cluster, args.namespace)
        elif args.command == 'scan' and args.operation == 'image' and args.reuse_within_seconds is not None:
            from app.collectors.runner import cached_inventory_scan
            result = cached_inventory_scan(args.reference, args.registry_url, args.platform, args.cache_dir,
                                           args.db, args.reuse_within_seconds)
        elif args.command == 'scan':
            # Complete validation/execution before touching the database.
            if args.operation == 'import':
                raw = read_bounded(args.report, 20 * 1024 * 1024)
                db_raw = read_bounded(args.db_metadata, 1024 * 1024) if args.db_metadata else None
                parsed = parse_report(raw, args.image, args.scanner_version, db_raw)
                context = {'provenance': 'imported'}
            else:
                parsed, raw, db_raw, resolution, execution = execute_scan(
                    args.reference, args.registry_url, args.platform, args.cache_dir)
                context = {'provenance': 'executed_local_trivy', 'resolution': resolution, 'execution': execution}
            with Store(args.db) as store:
                result = store.save_scan(parsed, raw, db_raw, **context)
        else:
            with Store(args.db) as store:
                if args.command == 'db':
                    store.initialize()
                    result = {'schema_version': store.connection.execute('PRAGMA user_version').fetchone()[0], 'status': 'initialized'}
                elif args.command == 'scans':
                    result = store.list_scans() if args.operation == 'list' else store.get_scan(args.scan_id)
                else:
                    result = store.list_findings() if args.operation == 'list' else store.get_finding(args.finding_id)
                if result is None:
                    raise ValueError('record not found')
        print(json.dumps(result, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False))
        return exit_code
    except (ArgumentsError, ValueError, ValidationError, RecursionError) as error:
        # Never echo raw scanner payloads or supplied secret-bearing fields in validation errors.
        message = 'record validation failed' if isinstance(error, ValidationError) else str(error)
        print(json.dumps({'error': {'code': 'INVALID_INPUT', 'message': message}}, sort_keys=True), file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error, RuntimeError, subprocess.SubprocessError, urllib.error.URLError) as error:
        message = str(error) if isinstance(error, ScannerError) else 'storage or external execution failed; inspect local prerequisites'
        print(json.dumps({'error': {'code': 'OPERATION_FAILED', 'message': message}}, sort_keys=True), file=sys.stderr)
        return 1
