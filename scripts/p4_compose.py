"""Fresh project-local Floci/ECR startup for P4 qualification."""
from contextlib import closing
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import subprocess
import time

from app.collectors.floci_ecr import ACCOUNT, REGION, _client
from scripts.p0_lab import ROOT, check_ports, local_docker

NETWORK = 'csle-p0-cis'
REPOSITORY = 'csle-p4/demo'


def validate_service(info, image_id, target_port, host_port, network=NETWORK):
    """Validate the real binding and pinned image after Docker starts the service."""
    if info['Image'] != image_id or not info['State']['Running']:
        raise ValueError('unexpected service image identity or state')
    settings = info['NetworkSettings']
    ports = {key: bindings for key, bindings in settings['Ports'].items() if bindings}
    expected = {f'{target_port}/tcp': [{'HostIp': '127.0.0.1', 'HostPort': str(host_port)}]}
    if ports != expected:
        raise ValueError('unexpected service port exposure')
    ip = IPv4Address(settings['Networks'].get(network, {}).get('IPAddress', ''))
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast:
        raise ValueError('invalid project network address')
    return str(ip)


def start_profile(run: Path, profile: str, api_port: int, registry_port: int, network=NETWORK):
    """Create a new retained lab. Failed attempts are never silently reused."""
    run = run.resolve(strict=True)
    if not re.fullmatch(r'csle-p4-[a-z0-9][a-z0-9-]{0,31}', profile):
        raise ValueError('invalid project profile name')
    if (run == ROOT / '.local/p4' or not run.is_relative_to(ROOT / '.local/p4')
            or not run.is_dir() or ':' in str(run)):
        raise ValueError('isolated .local/p4 run directory required')
    if network != NETWORK and not (re.fullmatch(r'csle-p7-[a-f0-9]{12}', network)
                                   and profile == network.replace('-p7-', '-p4-')):
        raise ValueError('project network/profile mismatch')
    ports = (api_port, registry_port)
    if len(set(ports)) != 2 or any(type(port) is not int or not 1024 <= port <= 65535 for port in ports):
        raise ValueError('distinct local ports required')
    check_ports(ports)
    images = json.loads((ROOT / 'toolchain.lock.json').read_text())['images']
    docker = local_docker()

    def output(*args):
        return subprocess.check_output([*docker, *args], text=True, timeout=45).strip()

    floci = profile + '-floci'
    registry = 'floci-aws-' + profile + '-ecr-registry'
    existing = set(output('ps', '-a', '--format', '{{.Names}}').splitlines())
    if existing.intersection((floci, registry)) or output(
            'ps', '-a', '-q', '--filter', 'label=com.docker.compose.project=' + profile):
        raise ValueError('existing project resource collision')
    output('network', 'inspect', network, '--format', '{{.Id}}')
    data = run / 'floci-data'
    data.mkdir(mode=0o700)
    (data / 'registry').mkdir(mode=0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith(('DOCKER_', 'COMPOSE_'))}
    env.update(CSLE_KIND_NETWORK=network, CSLE_PROFILE=profile, CSLE_FLOCI_IMAGE=images['floci']['reference'],
               CSLE_REGISTRY_IMAGE=images['registry']['reference'], CSLE_DATA=str(data),
               CSLE_API_PORT=str(api_port), CSLE_REGISTRY_PORT=str(registry_port))
    with (run / 'compose.log').open('xb') as log:
        subprocess.run([*docker, 'compose', '--project-name', profile, '--env-file', os.devnull,
                        '--file', str(ROOT / 'infra/p4-compose.yaml'), 'up', '--detach', '--no-recreate'],
                       env=env, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=240)

    def service(name, image, target_port, host_port):
        image_id = output('image', 'inspect', image['reference'], '--format', '{{.Id}}')
        info = json.loads(output('inspect', '--type', 'container', name))[0]
        return validate_service(info, image_id, target_port, host_port, network=network)

    service(floci, images['floci'], 4566, api_port)
    api = f'http://127.0.0.1:{api_port}'
    backing = f'{ACCOUNT}/{REGION}/{REPOSITORY}'
    uri = f'localhost:{api_port}/{backing}'
    with closing(_client(api)) as client:
        deadline = time.monotonic() + 90
        while True:
            try:
                before = client.describe_repositories(registryId=ACCOUNT)
                break
            except RuntimeError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(1)
        if before.get('repositories') != [] or before.get('nextToken'):
            raise ValueError('fresh emulator already contains repositories')
        created = client.create_repository(registryId=ACCOUNT, repositoryName=REPOSITORY)['repository']
        listed = client.describe_repositories(registryId=ACCOUNT)
        described = client.describe_repositories(registryId=ACCOUNT, repositoryNames=[REPOSITORY])
        for response in (listed, described):
            if response.get('nextToken') or len(response.get('repositories', [])) != 1:
                raise ValueError('unexpected repository listing')
        for repo in (created, listed['repositories'][0], described['repositories'][0]):
            if (repo.get('repositoryUri') != uri or repo.get('registryId') != ACCOUNT
                    or repo.get('repositoryName') != REPOSITORY):
                raise ValueError('created repository identity mismatch')
        empty = client.list_images(registryId=ACCOUNT, repositoryName=REPOSITORY)
        if empty.get('imageIds') != [] or empty.get('nextToken'):
            raise ValueError('fresh repository already contains images')
    address = service(registry, images['registry'], 5000, registry_port)
    mounts = json.loads(output('inspect', registry, '--format', '{{json .Mounts}}'))
    registry_mounts = [m for m in mounts if m['Destination'] == '/var/lib/registry']
    allowed_sources = {str(data / 'registry'), '/host_mnt' + str(data / 'registry')}
    if (len(registry_mounts) != 1 or registry_mounts[0]['Type'] != 'bind'
            or registry_mounts[0]['Source'] not in allowed_sources):
        raise ValueError('registry storage is not isolated to the fresh run directory')
    return {'storage': 'private_per_run_bind_mount', 'profile': profile, 'network': network, 'api_url': api,
            'registry_url': f'http://127.0.0.1:{registry_port}', 'registry_container': registry,
            'registry_ip': address, 'repository': REPOSITORY, 'backing_path': backing, 'repository_uri': uri,
            'floci_image': images['floci']['reference'], 'registry_image': images['registry']['reference'],
            'api_operations': {'CreateRepository': 'works', 'DescribeRepositories': 'works',
                               'ListImages_empty_repository': 'works'}, 'initial_image_count': 0}
