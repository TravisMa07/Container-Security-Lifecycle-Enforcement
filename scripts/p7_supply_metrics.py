"""Score one stabilized API-server observation per declared admission case."""

EXPECTED = {
    'valid': 'allow', 'hardened-control': 'allow',
    'unsigned': 'deny', 'wrong-subject': 'deny', 'expired': 'deny',
    'revoked': 'deny', 'privileged': 'deny',
}


def score(observed):
    if observed.keys() != EXPECTED.keys() or set(observed.values()) - {'allow', 'deny'}:
        raise ValueError('complete, classified admission observations required')
    return {
        'expected_allow': sum(outcome == 'allow' for outcome in EXPECTED.values()),
        'expected_deny': sum(outcome == 'deny' for outcome in EXPECTED.values()),
        'false_allow': sum(expected == 'deny' and observed[case] == 'allow' for case, expected in EXPECTED.items()),
        'false_deny': sum(expected == 'allow' and observed[case] == 'deny' for case, expected in EXPECTED.items()),
    }
