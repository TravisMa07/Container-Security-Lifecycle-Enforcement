"""Replay retained qualified P3 inputs through the P6 CLI without altering the P3 store."""

import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def main():
    qualification = json.loads((ROOT / 'docs/results/p3-qualification.json').read_text())
    source = ROOT / qualification['local_directory'] / 'evidence.sqlite3'
    scan = next(s for s in qualification['scan_evidence']
                if s['manifest_digest'] == qualification['replacement_digest'])
    cases = [('verified_assessment_id', 'pass_technical_check', 'requires_review'),
             ('regression_assessment_id', 'fail_technical_check', 'fail_technical_check')]
    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / 'copy.sqlite3'
        with sqlite3.connect(source.as_uri() + '?mode=ro', uri=True) as original, sqlite3.connect(database) as copy:
            original.backup(copy)
        for key, si2, pci in cases:
            assessment_id = qualification[key]
            state = next(case['actual'] for case in qualification['scenarios']
                         if case['assessment_id'] == assessment_id)
            dossier = {
                'schema_version': '1', 'demo_label': 'Historical lab replacement case',
                'asset_scope': state['inventory_scope'], 'kubernetes_version': '1.35.10',
                'image_digest': scan['manifest_digest'], 'records': [],
                'scan_id': scan['scan_id'], 'assessment_id': assessment_id,
            }
            path = Path(directory) / 'bundle.json'
            path.write_text(json.dumps(dossier))
            command = [sys.executable, '-m', 'app', 'compliance', 'report', '--db', str(database),
                       '--as-of', state['assessment_at'], '--bundle', str(path)]
            report = json.loads(subprocess.check_output(command, cwd=ROOT))
            states = {row['control_id']: row['assessment'] for row in report['results']}
            expected = {'RA-5': 'pass_technical_check', 'SI-2': si2, '6.3.3': pci}
            for control, outcome in expected.items():
                if states[control] != outcome:
                    raise AssertionError((control, outcome, states[control]))
            print(assessment_id, state['assessment_at'], expected)
            dossier['asset_scope'] = 'unrelated-namespace'
            path.write_text(json.dumps(dossier))
            denied = subprocess.run(command, cwd=ROOT, capture_output=True)
            if denied.returncode != 2 or 'scope' not in json.loads(denied.stderr)['error']['message']:
                raise AssertionError('unrelated namespace must be rejected')


if __name__ == '__main__':
    main()
