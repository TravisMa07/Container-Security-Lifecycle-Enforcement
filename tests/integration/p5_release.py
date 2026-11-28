"""Exercise release decisions with real pinned scans in the retained ARM64 lab."""
from collections import Counter
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def main():
    if not __debug__:
        raise RuntimeError('qualification requires Python assertions enabled')
    parent = ROOT / '.local/p5'
    parent.mkdir(exist_ok=True, parents=True)
    run = Path(tempfile.mkdtemp(dir=parent, prefix='release-'))
    db = run / 'evidence.sqlite3'
    default = ROOT / 'policy/release-policy.json'
    policy = json.loads(default.read_bytes())
    lock = json.loads((ROOT / 'toolchain.lock.json').read_bytes())
    images = lock['images']
    cases = []

    def gate(ref, path, expected):
        args = [sys.executable, '-m', 'app', '--db', str(db), 'policy', 'evaluate', 'image', ref,
                '--policy', str(path)]
        completed = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=660)
        (run / f'{len(cases)}.stderr').write_bytes(completed.stderr)
        result = json.loads(completed.stdout)
        assert result['decision'] == expected, result
        assert completed.returncode == (0 if expected == 'allow' else 1), completed.returncode
        cases.append(result)

    patched = images['p3_patched']['reference']
    original = '127.0.0.1:15120/000000000000/us-east-1/csle-p0/demo@' + images['demo']['linux_arm64_digest']
    gate(patched, default, 'allow')
    # The pinned DB snapshot used for qualification reports MEDIUM on the original fixture.
    strict = run / 'strict.json'
    strict.write_text(json.dumps(dict(policy, policy_version='strict-demo-v1',
                                      blocked_severities=['MEDIUM', 'HIGH', 'CRITICAL'])))
    gate(original, strict, 'deny')
    gate(patched.replace('127.0.0.1:15120', 'example.org'), default, 'deny')
    with socket.socket() as reserved:
        reserved.bind(('127.0.0.1', 0))
        authority = '127.0.0.1:' + str(reserved.getsockname()[1])
        offline_policy = run / 'unreachable.json'
        offline_policy.write_text(json.dumps(dict(policy, allowed_registries=[authority])))
        gate(patched.replace('127.0.0.1:15120', authority), offline_policy, 'review_required')
    cmd = [sys.executable, '-m', 'app', '--db', str(db), 'scans', 'list']
    scans = json.loads(subprocess.check_output(cmd, cwd=ROOT))
    assert len(scans) == 2 and all(s['provenance'] == 'executed_local_trivy' for s in scans)
    for result, reference in zip(cases[:2], [patched, original]):
        scan, = [s for s in scans if s['image']['source_reference'] == reference]
        assert scan['scan_id'] in result['evidence_ids']
    summary = {'revision': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
               'dirty': bool(subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT)),
               'cases': cases, 'scans': [{'scan_id': s['scan_id'], 'database': s['execution']['db_content_hash'],
                   'severity_counts': dict(Counter(f['severity'] for f in s['findings']))} for s in scans]}
    raw = json.dumps(summary, indent=2, sort_keys=True)
    (run / 'result.json').write_text(raw + '\n')
    print(raw)


if __name__ == '__main__':
    main()
