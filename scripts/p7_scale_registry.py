"""Mirror the pinned S2 fixture into a run-owned loopback registry."""

from contextlib import contextmanager
import http.client
import json
import re
import subprocess
import sys
import time
from uuid import uuid4

from app.collectors.oci import resolve
from scripts.p0_lab import ROOT, local_docker


@contextmanager
def original_image_registry():
    images = json.loads((ROOT / 'toolchain.lock.json').read_bytes())['images']
    digest = images['demo']['linux_arm64_digest']
    source = 'docker.io/library/alpine@' + digest
    docker = local_docker()
    name = 'csle-p7-scale-' + uuid4().hex[:12]
    registry_id = subprocess.check_output(
        [*docker, 'run', '--rm', '--detach', '--name', name, '--label', 'io.csle.scope=p7',
         '--publish', '127.0.0.1:15120:5000', images['registry']['reference']],
        text=True, timeout=180,
    ).strip()
    try:
        address = subprocess.check_output([*docker, 'port', registry_id, '5000/tcp'],
                                          text=True, timeout=15).strip()
        if not re.fullmatch(r'127\.0\.0\.1:[0-9]+', address):
            raise ValueError('expected an exclusively loopback registry')
        # Docker publishes the port before Distribution starts serving its API.
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            connection = http.client.HTTPConnection(address, timeout=2)
            try:
                connection.request('GET', '/v2/')
                response = connection.getresponse()
                if response.status == 200 and response.read(16).strip() == b'{}':
                    break
            except (OSError, http.client.HTTPException):
                pass
            finally:
                connection.close()
            time.sleep(0.25)
        else:
            raise RuntimeError('local S2 registry failed its /v2/ readiness check')
        repository = address + '/' + name + '/alpine'
        temporary_tag = repository + ':fixture'
        subprocess.run([*docker, 'pull', '--platform', 'linux/arm64', source],
                       check=True, timeout=240, stdout=sys.stderr)
        subprocess.run([*docker, 'tag', source, temporary_tag], check=True, timeout=30)
        try:
            subprocess.run([*docker, 'push', temporary_tag], check=True, timeout=240, stdout=sys.stderr)
            reference = repository + '@' + digest
            resolve(reference, 'http://' + address, 'linux/arm64')
            yield reference
        finally:
            subprocess.run([*docker, 'image', 'rm', temporary_tag], check=True, timeout=30, stdout=sys.stderr)
    finally:
        subprocess.run([*docker, 'stop', registry_id], check=True, timeout=45, stdout=sys.stderr)
