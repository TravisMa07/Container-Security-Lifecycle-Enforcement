"""P4 clean Compose/OCI/scan/Kind/attachment acceptance on the local ARM64 lab."""
import argparse
import base64
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import socket
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT))
from app.store.db import Store
from scripts import p3_fixtures as fixture
from scripts.p0_attestation import validate_scan
from scripts.p0_lab import local_docker
from p4_real import ecr_checks, pull_layout, runtime_observations


def free_ports():
    # Hold both sockets during selection. Compose fails closed if another
    # process subsequently claims a port before provisioning.
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(2)]
        for sock in sockets:
            sock.bind(('127.0.0.1', 0))
        return [sock.getsockname()[1] for sock in sockets]


@contextmanager
def owned_image_tag(recorder, docker, target, pinned_ids):
    """Preserve existing tags and remove the verified local fixture tag on exit."""
    def current():
        return recorder.run([*docker, 'image', 'ls', '--no-trunc', '--filter',
                             'reference=' + target, '--format', '{{.ID}}']).decode().strip()

    if current():
        raise ValueError('local fixture tag already exists')
    identity = None

    def verify():
        nonlocal identity
        observed = current()
        if observed not in pinned_ids or (identity is not None and observed != identity):
            raise ValueError('local fixture tag differs from its pinned image')
        identity = observed

    try:
        yield verify
    finally:
        observed = current()
        if observed:
            if observed not in pinned_ids or (identity is not None and observed != identity):
                raise ValueError('local fixture tag ownership changed; preserving tag')
            recorder.run([*docker, 'image', 'rm', target])
            if current():
                raise ValueError('local fixture tag still present after cleanup')


def build_and_push(run, profile, lock):
    recipe = json.loads((fixture.RECIPE_DIR / 'recipe.json').read_bytes())
    context = fixture.prepare_context(recipe, run / 'context')
    docker = local_docker()
    recorder = fixture.Recorder(run)
    target = profile['repository_uri'] + ':fixed'
    # The SDK checks the emulator URI when provisioning; keep routing local
    # even if a different emulator response is accidentally passed here.
    from urllib.parse import urlsplit
    api_port = urlsplit(profile['api_url']).port
    if target != f'localhost:{api_port}/000000000000/us-east-1/csle-p4/demo:fixed':
        raise ValueError('unexpected build destination')
    build = fixture.build_arguments(docker, context, no_cache=True, target=target)
    recorder.run(build)
    pin = lock['images']['p3_patched']
    # Classic and containerd Docker image stores expose config or manifest IDs.
    with owned_image_tag(recorder, docker, target, {pin['config_digest'], pin['linux_arm64_digest']}) as verify:
        recorder.run([*docker, 'load', '--input', run / 'image.tar'])
        verify()
        config = run / 'docker-config'
        config.mkdir(mode=0o700)
        auth = base64.b64encode(b'AWS:floci').decode()
        (config / 'config.json').write_text(json.dumps({'auths': {f'localhost:{api_port}': {'auth': auth}}}))
        recorder.run([*docker, '--config', config, 'push', target])
    manifest = fixture.fetch(profile['registry_url'] + '/v2/' + profile['backing_path'] +
                             '/manifests/fixed', fixture.MAX_ASSET_BYTES)
    selected = fixture.digest(manifest)
    if selected != lock['images']['p3_patched']['linux_arm64_digest']:
        raise ValueError('freshly built and pushed image differs from the pinned fixture')
    return selected


def main():
    from scripts.p4_compose import start_profile
    from scripts.p4_attachment import verify_attachment

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--allow-privileged-local', action='store_true', required=True,
                        help='start a fresh project Floci instance with local Docker socket access')
    parser.parse_args()
    if not __debug__:
        raise RuntimeError('acceptance requires Python assertions enabled')
    profile_name = 'csle-p4-' + uuid.uuid4().hex[:10]
    run = ROOT / '.local/p4' / profile_name
    run.mkdir(parents=True, mode=0o700)
    print('Private evidence directory:', run, file=sys.stderr, flush=True)
    lock = json.loads((ROOT / 'toolchain.lock.json').read_bytes())
    profile = start_profile(run, profile_name, *free_ports())
    (run / 'profile.json').write_text(json.dumps(profile, indent=2))
    digest = build_and_push(run, profile, lock)
    backing = profile['backing_path']
    registry = profile['registry_url']
    api = profile['api_url']
    repo = profile['repository']
    descriptors = pull_layout(run / 'oci', digest, registry, backing)
    operations = ecr_checks(digest, api, repo)
    db = run / 'evidence.sqlite3'
    cmd = [sys.executable, '-m', 'app', '--db', str(db)]
    def cli(*args):
        return json.loads(subprocess.check_output([*cmd, *args], cwd=ROOT, timeout=660))
    receipt = cli('registry', 'sync', '--provider', 'floci-ecr', '--api-url', api,
                  '--registry-url', registry, '--repository', repo, '--digest', digest)
    assert receipt['tags'] == ['fixed'] and receipt['provenance'] == 'emulated_aws_ecr'
    assert receipt['requested_digest'] == digest and cli('registry', 'list') == [receipt]
    assert receipt['resolution']['config_digest'] == descriptors[0]['digest'] == lock['images']['p3_patched']['config_digest']
    image = registry.removeprefix('http://') + '/' + backing + '@' + digest
    saved = cli('scan', 'image', image, '--registry-url', registry)
    scan = cli('scans', 'show', saved['scan_id'])
    assert scan['provenance'] == 'executed_local_trivy' and scan['resolution'] == receipt['resolution']
    assert scan['findings'] and all(f['image_digest'] == digest for f in scan['findings'])
    observations = runtime_observations(digest, profile['registry_container'], backing, db)
    with Store(db) as store:
        report = json.loads(store._read_document(scan['source_document_hash']))
        metadata = json.loads(store._read_document(scan['db_document_hash']))
    try:
        validate_scan(report, metadata, digest, datetime.now(timezone.utc))
    except ValueError as error:
        feasibility_gate = {'result': 'deny', 'reason': str(error)}
    else:
        feasibility_gate = {'result': 'pass', 'scope': 'P0 feasibility policy only'}

    attachment = verify_attachment(run, image, receipt, scan)
    result = {'revision': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
              'dirty_working_tree': bool(subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT)),
              'profile': profile, 'manifest_digest': digest, 'descriptors': descriptors,
              'api_operations': operations, 'receipt_id': receipt['receipt_id'], 'scan_id': scan['scan_id'],
              'scan_document_hash': scan['source_document_hash'], 'db_hash': scan['execution']['db_content_hash'],
              'finding_count': len(scan['findings']), 'kind_observations': observations,
              'feasibility_policy': feasibility_gate, 'attachment': attachment,
              'docker_driver': subprocess.check_output([*local_docker(), 'info', '--format',
                  '{{json .DriverStatus}}'], text=True).strip()}
    (run / 'result.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
