"""Generate a new private local demonstration identity and its public trust profile."""
import argparse
import json
from pathlib import Path
import sys
import tempfile
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.attestation import _cosign, issue
from app.models import sha256_bytes
from app.release_policy import load_policy


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sign-demo', action='store_true', help='also issue for the pinned patched fixture')
    args = parser.parse_args()
    parent = ROOT / '.local/p5/keys'
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory = Path(tempfile.mkdtemp(prefix='demo-', dir=parent))
    private = directory / 'issuer'
    private.mkdir(mode=0o700)
    with _cosign(b'') as (_, command):
        command('key generation', ['generate-key-pair', '--output-key-prefix', private / 'identity'])
    key = private / 'identity.key'
    key.chmod(0o600)
    public = directory / 'identity.pub'
    (private / 'identity.pub').rename(public)
    path = ROOT / 'policy/release-policy.json'
    trust = directory / 'trust.json'
    trust.write_text(json.dumps({'schema_version': '1', 'public_key': str(public),
                                 'signer_identity': sha256_bytes(public.read_bytes()),
                                 'policy_hash': load_policy(path).policy_hash,
                                 'active_assessment_id': str(uuid4()), 'max_age_seconds': 600}, indent=2) + '\n')
    result = {'trust': str(trust), 'local_dev_key': str(key), 'policy': str(path)}
    if args.sign_demo:
        reference = json.loads((ROOT / 'toolchain.lock.json').read_bytes())['images']['p3_patched']['reference']
        result['predicate'] = issue(reference, path, directory / 'evidence.sqlite3', trust, key)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
