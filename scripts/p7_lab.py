"""Create and tear down one explicitly owned, isolated P7 evaluation lab."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import ipaddress
import os
from pathlib import Path
import re
import subprocess
import sys

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.bootstrap_tools import download
from scripts.p0_lab import ROOT, local_docker, require_privilege_authorization


BASE = ROOT / '.local/p7/labs'
ID = re.compile('[a-f0-9]{64}')


def lab_identity(run_id):
    if not isinstance(run_id, str) or not re.fullmatch('[a-f0-9]{12}', run_id):
        raise ValueError('expected a 12-character lowercase hexadecimal run ID')
    cluster = 'csle-p7-' + run_id
    return dict(run_id=run_id, cluster=cluster, context='kind-' + cluster,
                network=cluster, node=cluster + '-control-plane',
                kubeconfig=str(BASE / run_id / 'kubeconfig'),
                node_tag=cluster + '-node:local')


def supply_names(lab):
    profile = 'csle-p4-' + lab['run_id']
    return profile, profile + '-floci', 'floci-aws-' + profile + '-ecr-registry'


def cleanup_order(lab, network, actual):
    """Check every membership and ownership fact before proposing removals."""
    _, floci, registry = supply_names(lab)
    order = [floci, registry, lab['node']]
    owned = lab['container_ids']
    if (not set(owned) <= set(order) or len(set(owned.values())) != len(owned)
            or not all(ID.fullmatch(i) for i in owned.values())):
        raise ValueError('invalid recorded container ownership')
    if (network['Name'] != lab['network'] or network['Id'] != lab['network_id']
            or not ID.fullmatch(network['Id'])
            or network['Labels'].get('io.csle.p7.run') != lab['run_id']):
        raise ValueError('network ownership changed')
    if any(owned.get(name) != ident for name, ident in actual.items()):
        raise ValueError('unexpected or replaced container')
    attached = {ident: item['Name'] for ident, item in network['Containers'].items()}
    if attached != {ident: name for name, ident in actual.items()}:
        raise ValueError('unexpected, detached or renamed network member')
    return [actual[name] for name in order if name in actual]


def private_dir(run_id):
    directory = Path(lab_identity(run_id)['kubeconfig']).parent
    if directory.resolve() != directory:
        raise ValueError('symlinked lab path')
    return directory


@contextmanager
def locked(run_id, create=False):
    directory = private_dir(run_id)
    if create:
        directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    with (directory / 'lock').open('a') as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield directory


def save(lab):
    path = private_dir(lab['run_id']) / 'lab.json'
    staged = path.with_suffix('.tmp')
    staged.write_text(json.dumps(lab, indent=2) + '\n')
    staged.replace(path)


def read(run_id):
    expected = lab_identity(run_id)
    lab = json.loads((private_dir(run_id) / 'lab.json').read_text())
    if any(lab.get(k) != v for k, v in expected.items()):
        raise ValueError('receipt does not name the expected lab')
    return lab


class Host:
    def __init__(self, lab):
        self.docker = local_docker()
        self.lab = lab
        self.env = {k: v for k, v in os.environ.items()
                    if k not in ('DOCKER_CONTEXT', 'DOCKER_HOST', 'KUBECONFIG')}
        self.env.update(DOCKER_HOST=self.docker[2], KUBECONFIG=lab['kubeconfig'],
                        KIND_EXPERIMENTAL_PROVIDER='docker',
                        KIND_EXPERIMENTAL_DOCKER_NETWORK=lab['network'])

    def run(self, *args, timeout=180):
        directory = private_dir(self.lab['run_id'])
        with (directory / 'commands.log').open('a') as log:
            print(datetime.now(timezone.utc).isoformat(), *args, file=log, flush=True)
            p = subprocess.run(args, cwd=ROOT, env=self.env, text=True, stdout=subprocess.PIPE,
                               stderr=log, timeout=timeout)
            print(p.stdout, file=log)
            p.check_returncode()
        return p.stdout.strip()

    def engine(self, *args):
        return self.run(*self.docker, *args)

    def inventory(self, resource, fmt):
        return dict(line.split('\t', 1) for line in
                    self.engine(*resource, '--no-trunc', '--format', fmt).splitlines())

    def containers(self):
        return self.inventory(['ps', '-a'], '{{.Names}}\t{{.ID}}')

    def networks(self):
        return self.inventory(['network', 'ls'], '{{.Name}}\t{{.ID}}')

    def tags(self):
        return self.inventory(['image', 'ls'], '{{.Repository}}:{{.Tag}}\t{{.ID}}')

    def inspect(self, resource, name):
        return json.loads(self.engine(resource, 'inspect', name))[0]


def validated_node(record, spec, info):
    fields = {'version': spec['version'], 'architecture': spec['architecture'],
              'source_archive_sha256': spec['sha256'], 'base_reference': spec['base_reference']}
    if (any(record.get(k) != v for k, v in fields.items())
            or info['Id'] != record['docker_config_id'] or info['Architecture'] != spec['architecture']):
        raise ValueError('node build receipt or current Docker identity mismatched')


def prepare_node(host, lab, spec, node_record):
    tag = lab['node_tag']
    if node_record:
        record = json.loads(node_record.read_text())
        validated_node(record, spec, host.inspect('image', record['tag']))
        host.engine('image', 'tag', record['docker_config_id'], tag)
    else:
        archive = ROOT / '.tools/downloads' / spec['sha256']
        archive.parent.mkdir(parents=True, exist_ok=True)
        if not archive.exists():
            download(spec['url'], archive, max_bytes=512 * 1024 * 1024)
        with archive.open('rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != spec['sha256']:
                raise ValueError('node archive checksum mismatch')
        host.run(ROOT / '.tools/bin/kind', 'build', 'node-image', '--type', 'file', archive,
                 '--arch', spec['architecture'], '--base-image', spec['base_reference'],
                 '--image', tag, timeout=1200)
    info = host.inspect('image', tag)
    record = dict(tag=tag, docker_config_id=info['Id'], architecture=info['Architecture'],
                  source_archive_sha256=spec['sha256'], version=spec['version'],
                  base_reference=spec['base_reference'])
    validated_node(record, spec, info)
    (private_dir(lab['run_id']) / 'node-image.json').write_text(json.dumps(record, indent=2))
    lab['node_image_id'] = info['Id']
    save(lab)


def verify_container(host, lab, name, ident):
    profile, floci, registry = supply_names(lab)
    c = host.inspect('container', ident)
    labels = c['Config']['Labels'] or {}
    networks = c['NetworkSettings']['Networks']
    expected_networks = {lab['network']}
    if name == registry and 'bridge' in networks:
        # Floci creates Distribution on Docker's default bridge before connecting the lab network.
        bridge = host.inspect('network', 'bridge')
        if (bridge['Name'] != 'bridge' or bridge['Driver'] != 'bridge'
                or bridge['Options'].get('com.docker.network.bridge.default_bridge') != 'true'
                or networks['bridge']['NetworkID'] != bridge['Id']):
            raise ValueError('unexpected Distribution bridge attachment')
        expected_networks.add('bridge')
    if (c['Name'] != '/' + name or c['Id'] != ident or set(networks) != expected_networks
            or networks[lab['network']]['NetworkID'] != lab['network_id']):
        raise ValueError('container ownership or network mismatch')
    if name == lab['node']:
        if (labels.get('io.x-k8s.kind.cluster') != lab['cluster']
                or labels.get('io.x-k8s.kind.role') != 'control-plane'
                or c['Image'] != lab['node_image_id']):
            raise ValueError('unexpected Kind node identity')
        return
    if name not in (floci, registry):
        raise ValueError('unexpected container name')
    key = 'floci' if name == floci else 'registry'
    images = json.loads((ROOT / 'toolchain.lock.json').read_text())['images']
    if c['Image'] != host.inspect('image', images[key]['reference'])['Id']:
        raise ValueError('unexpected service image identity')
    data = ROOT / '.local/p4' / profile / 'floci-data'
    if data.resolve() != data:
        raise ValueError('unexpected private bind directory')
    if name == floci:
        if (labels.get('com.docker.compose.project') != profile
                or labels.get('com.docker.compose.service') != 'floci'):
            raise ValueError('unexpected Compose project')
        source, destination = str(data), str(data)
    else:
        source, destination = str(data / 'registry'), '/var/lib/registry'
    mounts = [m for m in c['Mounts'] if m['Destination'] == destination]
    if (len(mounts) != 1 or mounts[0]['Type'] != 'bind'
            or mounts[0]['Source'] not in (source, '/host_mnt' + source)):
        raise ValueError('unexpected private bind mount')


def enroll(host, lab, names, required):
    actual = host.containers()
    for name in names:
        if name not in actual:
            if required:
                raise ValueError('missing expected container: ' + name)
            continue
        ident = actual[name]
        if lab['container_ids'].get(name, ident) != ident:
            raise ValueError('recorded container replaced')
        verify_container(host, lab, name, ident)
        lab['container_ids'][name] = ident
    save(lab)


def enroll_supply(run_id):
    with locked(run_id):
        lab = read(run_id)
        enroll(Host(lab), lab, supply_names(lab)[1:], True)


def up(run_id, authorized, node_record=None):
    require_privilege_authorization(authorized)
    with locked(run_id, create=True):
        lab = dict(lab_identity(run_id), container_ids={}, status='preflight')
        host = Host(lab)
        names = {lab['node'], *supply_names(lab)[1:]}
        if (lab['network'] in host.networks() or names.intersection(host.containers())
                or lab['node_tag'] in host.tags()):
            raise ValueError('existing lab resource collision')
        manifest = json.loads((ROOT / 'toolchain.lock.json').read_text())
        spec = manifest['kyverno_chart']
        chart = ROOT / '.tools/charts' / ('kyverno-' + spec['version'] + '.tgz')
        if hashlib.sha256(chart.read_bytes()).hexdigest() != spec['sha256']:
            raise ValueError('chart checksum mismatch')
        lab.update(status='creating', chart_sha256=spec['sha256'])
        save(lab)
        prepare_node(host, lab, manifest['node_build'], node_record)
        # Docker Desktop's default pools may be exhausted by unrelated labs.
        existing = json.loads(host.engine('network', 'inspect', *host.networks().values()))
        used = [ipaddress.ip_network(entry['Subnet']) for net in existing
                for entry in net['IPAM']['Config'] or [] if entry.get('Subnet')]
        offset = int(run_id, 16) % 256
        for index in range(256):
            subnet = ipaddress.ip_network(f'10.254.{(offset + index) % 256}.0/24')
            if not any(subnet.overlaps(other) for other in used if other.version == 4):
                break
        else:
            raise ValueError('no unused P7 Docker subnet')
        lab['network_id'] = host.engine('network', 'create', '--subnet', str(subnet), '--label',
                                        'io.csle.p7.run=' + run_id, lab['network'])
        save(lab)
        host.run(ROOT / '.tools/bin/kind', 'create', 'cluster', '--name', lab['cluster'],
                 '--kubeconfig', lab['kubeconfig'], '--image', lab['node_tag'],
                 '--config', ROOT / 'infra/p0/kind.yaml', '--wait', '300s', timeout=480)
        enroll(host, lab, [lab['node']], True)
        Path(lab['kubeconfig']).chmod(0o600)
        kube = ['kubectl', '--kubeconfig', lab['kubeconfig'], '--context', lab['context']]
        nodes = json.loads(host.run(*kube, 'get', 'nodes', '-o', 'json'))['items']
        if (len(nodes) != 1 or nodes[0]['metadata']['name'] != lab['node']
                or nodes[0]['status']['nodeInfo']['kubeletVersion'] != manifest['node_build']['version']
                or not any(c['type'] == 'Ready' and c['status'] == 'True'
                           for c in nodes[0]['status']['conditions'])):
            raise ValueError('unexpected node or readiness')
        lab['node_uid'] = nodes[0]['metadata']['uid']
        save(lab)
        host.run(ROOT / '.tools/bin/helm', 'install', 'kyverno', chart, '--kubeconfig',
                 lab['kubeconfig'], '--kube-context', lab['context'], '-n', 'kyverno',
                 '--create-namespace', '-f', ROOT / 'infra/p0/kyverno-values.json',
                 '--wait', '--timeout', '8m', timeout=510)
        host.run(*kube, '-n', 'kyverno', 'wait', '--for=condition=Available', 'deploy',
                 '--all', '--timeout=120s')
        workloads = json.loads(host.run(*kube, '-n', 'kyverno', 'get', 'deploy', '-o', 'json'))['items']
        controllers = {w['metadata']['name']: w['status'].get('availableReplicas', 0) for w in workloads}
        expected = {'kyverno-' + name + '-controller' for name in
                    ('admission', 'background', 'cleanup', 'reports')}
        if set(controllers) != expected or min(controllers.values()) < 1:
            raise ValueError('Kyverno controllers unavailable')
        lab.update(kyverno_available=controllers, status='ready')
        save(lab)
        print(private_dir(run_id) / 'lab.json')


def down(run_id):
    with locked(run_id):
        lab = read(run_id)
        host = Host(lab)
        tag = host.tags().get(lab['node_tag'])
        if tag is not None and tag != lab.get('node_image_id'):
            raise ValueError('node image tag changed')
        networks = host.networks()
        current = host.containers()
        names = {lab['node'], *supply_names(lab)[1:]}
        if any(name not in names for name, ident in current.items() if ident in lab['container_ids'].values()):
            raise ValueError('owned container renamed')
        if lab['network'] in networks:
            if networks[lab['network']] != lab.get('network_id'):
                raise ValueError('recorded network replaced')
            enroll(host, lab, names, False)
            net = host.inspect('network', lab['network_id'])
            actual = {k: v for k, v in host.containers().items() if k in names}
            ids = cleanup_order(lab, net, actual)
            for ident in ids:
                host.engine('container', 'rm', '--force', '--volumes', ident)
            host.engine('network', 'rm', lab['network_id'])
        elif (names.intersection(current) or lab.get('network_id') in networks.values()):
            raise ValueError('missing original network while run resources remain')
        if tag:
            host.engine('image', 'rm', lab['node_tag'])
        if (names.intersection(host.containers()) or lab['network'] in host.networks()
                or lab['node_tag'] in host.tags()):
            raise ValueError('cleanup verification failed')
        lab.update(status='removed', removed_at=datetime.now(timezone.utc).isoformat())
        save(lab)
        print(private_dir(run_id) / 'lab.json')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('up', 'down', 'reset'))
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--new-run-id')
    parser.add_argument('--node-record', type=Path)
    parser.add_argument('--allow-privileged-local', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == 'reset':
        require_privilege_authorization(args.allow_privileged_local)
        if private_dir(args.new_run_id).exists() or args.new_run_id == args.run_id:
            raise ValueError('new unused run ID required')
        down(args.run_id)
        up(args.new_run_id, True, args.node_record)
    elif args.action == 'up':
        up(args.run_id, args.allow_privileged_local, args.node_record)
    else:
        down(args.run_id)


if __name__ == '__main__':
    main()
