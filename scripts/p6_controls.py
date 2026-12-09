"""Replay S10 through the installed application and retain both historical exports."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BUNDLE = ROOT / 'demos/p6/payments.json'
AS_OF = '2026-11-28T03:26:00Z'


def export(db, fmt):
    return subprocess.run(
        [sys.executable, '-m', 'app', 'compliance', 'report', '--db', str(db),
         '--bundle', str(BUNDLE), '--as-of', AS_OF, '--format', fmt],
        cwd=ROOT, check=True, stdout=subprocess.PIPE,
    ).stdout


def main():
    destination = ROOT / '.local/p6'
    destination.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=destination) as run:
        for fmt in ('json', 'html'):
            first = export(Path(run) / 'first.sqlite3', fmt)
            if first != export(Path(run) / 'second.sqlite3', fmt):
                raise ValueError(f'{fmt} export changed on independent replay')
            path = destination / f'payments.{fmt}'
            path.write_bytes(first)
            print(f'{hashlib.sha256(first).hexdigest()}  {path.relative_to(ROOT)}')
    report = json.loads((destination / 'payments.json').read_bytes())
    print(f'{len(report["results"])} technical assessments at {AS_OF}')


if __name__ == '__main__':
    main()
