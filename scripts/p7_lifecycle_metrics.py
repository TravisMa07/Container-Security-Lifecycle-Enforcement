"""Offline scoring for the four controlled rollout points and the observer outage."""
from datetime import datetime


EXPECTED = {
    'initial': ('open', 'running', 'running'),
    'retained': ('open', 'configured_not_running', 'configured_not_running'),
    'replaced': ('verified_in_scope', 'historical_observed', 'no_current_reference'),
    'reintroduced': ('regressed', 'running', 'running'),
}


def score_stages(rows):
    if [row['stage'] for row in rows] != list(EXPECTED):
        raise ValueError('four ordered stages required')
    if len({row['assessment_id'] for row in rows}) != len(rows):
        raise ValueError('distinct assessments required')
    result = {'support': len(rows), 'correct_remediation': 0, 'correct_exposure': 0,
              'correct_periodic': 0, 'false_closures': 0,
              'regression_linked': rows[-1]['regression_of'] == rows[2]['assessment_id']}
    for row in rows:
        remediation, exposure, periodic = EXPECTED[row['stage']]
        result['correct_remediation'] += row['remediation'] == remediation
        result['correct_exposure'] += row['exposure'] == exposure
        result['correct_periodic'] += row['periodic'] == periodic
        result['false_closures'] += row['remediation'] == 'verified_in_scope' and remediation != 'verified_in_scope'
    return result


def score_restart(times):
    keys = ('gap_start', 'stopped', 'before_create', 'confirmed_gone', 'restart', 'gap_end', 'converged')
    values = [datetime.fromisoformat(times[k]) for k in keys]
    if any(v.tzinfo is None for v in values) or values != sorted(values):
        raise ValueError('recorded coverage gap must enclose both the missed Job and observer outage')
    def elapsed(first, last):
        return (values[last] - values[first]).total_seconds()
    return dict(gap_seconds=elapsed(0, 5), downtime_seconds=elapsed(1, 4), recovery_seconds=elapsed(4, 6))
