"""Scan the vetted immutable ARM64 fixture on an ephemeral Linux CI runner."""
import json
import platform
import subprocess
import sys

from bootstrap_tools import ROOT, download, install_verified


def main():
    if (platform.system(), platform.machine()) != ('Linux', 'x86_64'):
        raise ValueError('requires the Linux x86_64 CI profile')
    lock = json.loads((ROOT / 'toolchain.lock.json').read_text())
    spec = lock['profiles']['linux-x86_64']['trivy']
    archive = ROOT / '.tools/downloads' / spec['sha256']
    archive.parent.mkdir(parents=True, exist_ok=True)
    if not archive.is_file():
        download(spec['url'], archive)
    actual = install_verified(archive, ROOT / '.tools/bin/trivy', spec['sha256'], spec['member'])
    if 'sha256:' + actual != spec['executable_sha256']:
        raise ValueError('scanner executable differs from CI pin')
    digest = lock['images']['ci_release']['linux_arm64_digest']
    authority = '127.0.0.1:15120'
    destination = authority + '/csle-ci/alpine'
    subprocess.run(['docker', 'run', '-d', '--name', 'csle-p5-ci', '-p', authority + ':5000',
                    lock['images']['registry']['reference']], check=True, timeout=120)
    subprocess.run(['skopeo', 'copy', '--retry-times', '3', '--preserve-digests', '--dest-tls-verify=false',
                    'docker://docker.io/library/alpine@' + digest, 'docker://' + destination + ':demo'],
                   check=True, timeout=240)
    subprocess.run([sys.executable, '-m', 'app', 'policy', 'evaluate', 'image', destination + '@' + digest,
                    '--policy', 'policy/release-policy.json'], cwd=ROOT, check=True, timeout=720)


if __name__ == '__main__':
    main()
