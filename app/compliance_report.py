"""Assemble and display the same frozen assessment in both export formats."""

from datetime import datetime
from html import escape

from app.compliance import evaluate, sources
from app.compliance_evidence import load_bundle
from app.models import canonical_json, sha256_bytes, utc


def build_report(db_path, bundle_path, as_of):
    cutoff = datetime.fromisoformat(utc(as_of))
    bundle = load_bundle(db_path, bundle_path)
    evidence = {record['evidence_id']: record for record in bundle['records']}
    source_reviews = sources()
    results = evaluate(bundle, cutoff)
    for row in results:
        if row['source_review_id'] not in source_reviews or not evidence.keys() >= set(row['evidence_ids']):
            raise ValueError('unresolved report evidence or source reference')
    recorded = sorted(key for key, record in evidence.items()
                      if record['provenance'] == 'recorded_qualification')
    lineage = ({
        'evidence_ids': recorded,
        'source': 'docs/results/p5-admission-qualification.json',
        'source_revision': '3546ad1e47e4c153d023c6332ec78f1117cc82d0',
        'source_sha256': 'sha256:ed782711b163b94ac5dfa5eede5216aa1322cb3d641aaae4b9582defc06db4b9',
    } if recorded else {})
    return {
        'schema_version': '1',
        'as_of': as_of,
        'demo_label': bundle['demo_label'],
        'asset_scope': bundle['asset_scope'],
        'image_digest': bundle['image_digest'],
        'kubernetes_version': bundle['kubernetes_version'],
        'bundle_sha256': sha256_bytes(canonical_json(bundle).encode()),
        'recorded_qualification': lineage,
        'disclaimer': 'This technical evidence report does not certify compliance. '
                      'Each assessment applies only to its stated technical procedure, asset and time.',
        'results': results,
        'evidence': evidence,
        'sources': source_reviews,
    }


def _fields(values):
    return '<dl>' + ''.join(
        f'<dt>{escape(key)}</dt><dd>{_display(value)}</dd>'
        for key, value in values.items()
    ) + '</dl>'


def _display(value):
    if isinstance(value, dict):
        return _fields(value)
    if isinstance(value, list):
        if not value:
            return 'None recorded'
        return '<ul>' + ''.join(f'<li>{_display(item)}</li>' for item in value) + '</ul>'
    if value is None:
        return 'Unspecified'
    return escape(str(value))


def render_html(report):
    """Render user-controlled content only in escaped text nodes."""
    rows = []
    for row in report['results']:
        rows.append(
            '<tr><th scope="row">' + escape(row['framework']) + '<br>' + escape(row['control_id']) +
            '</th><td>' + escape(row['assessment']) + '</td><td>' + escape(row['technical_procedure']) +
            '<details><summary>Evidence and assessment details</summary>' + _fields(row) +
            '<p><a href="' + escape(row['reference_url'], quote=True) + '">Official framework source</a></p>' +
            '</details></td></tr>'
        )
    metadata = {key: report[key] for key in (
        'asset_scope', 'image_digest', 'kubernetes_version', 'as_of', 'bundle_sha256'
    )}
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<title>Workload technical evidence</title><style>'
        'body{max-width:76rem;margin:auto;padding:2rem;font:1rem/1.5 system-ui;color:#182633}'
        'h1,h2{line-height:1.25}table{border-collapse:collapse;width:100%}'
        'th,td{text-align:left;vertical-align:top;padding:.6rem;border-bottom:1px solid #ccd5db}'
        'dt,summary{font-weight:600}dd{margin:0 0 .5rem 1rem}details{margin:.5rem 0}'
        'body{overflow-wrap:anywhere}summary{cursor:pointer}th{background:#f1f5f7}'
        '@media(max-width:40rem){body{padding:.6rem}th,td{padding:.3rem}}'
        '</style></head><body><main><h1>' + escape(report['demo_label']) +
        '</h1><p>' + escape(report['disclaimer']) + '</p>' + _fields(metadata) +
        '<h2>Technical assessments</h2><table><thead><tr><th>Control</th><th>Assessment</th>'
        '<th>Procedure</th></tr></thead><tbody>' + ''.join(rows) + '</tbody></table>'
        '<h2>Evidence records</h2>' + _fields(report['evidence']) +
        '<h2>Evidence origin</h2>' + _display(report['recorded_qualification']) +
        '<h2>Reviewed sources</h2>' + _fields(report['sources']) + '</main></body></html>'
    )
