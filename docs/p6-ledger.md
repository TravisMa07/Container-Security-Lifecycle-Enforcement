# P6 technical evidence qualification

Base `aee6cd27389d7adb5ac412aeb7a7bc6a02928679` is the fetched P5 merge. Issue [#7](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/7) owns S10. The [source review](framework-sources.md) identifies the exact CIS, NIST and PCI publications used for mapping. The supplied CIS and PCI publications stay private.

The expectations author owns the independent [design](p6-design.md) and CLI contract cases. The evaluator author owns mappings and technical assessments. The evidence author owns the SQLite evidence reader and frozen payment scenario. The integration owner owns CLI, migration, rendering, qualification and delivery. All four started from the same base. This phase exercises a local report from frozen inputs.

Behavioral red on the unmodified application at the base revision, with the independent test in the working tree: `.tools/venv/bin/python -m unittest discover -s tests/contract -p test_p6_report.py -v` ran one case. A valid empty bundle should return eleven insufficient-evidence rows. The CLI returned exit 2 with INVALID_INPUT because the compliance command was absent. The test harness and existing CLI ran normally.

A second negative case on the implementation working tree exposed an unrelated policy version earning a CIS 5.2.2 pass. Running the report contract tests with `-k unrelated` reproduced it. The corrected evaluator requires matching policy identity before using the recorded denial. The independent contract suite subsequently passed.

Additional native-store checks use P3's previously qualified replacement and regression as independent expectations. A local scan ID must resolve to a digest-matched, executed, trusted Trivy record. A lifecycle ID must replay under the recorded engine and match the selected cluster/namespace scope and replacement digest. At their original observation cutoffs the verified case should pass SI-2, the regressed case should fail SI-2, and the verified case should leave PCI 6.3.3 under manual review. Imported scans, dangling IDs or a different namespace cannot substitute. These checks extend the frozen fixture cases without changing their expected outcomes.

## S10 qualification

On 2026-12-09 at 05:20 UTC the CLI at `3ffa5bd663ff36387795aa2386a801aecee91c37` produced the [JSON sample](results/p6-payments.json) and [HTML sample](results/p6-payments.html) from the [frozen payment dossier](../demos/p6/payments.json). The independent expectation freeze is `d7fbd1b`. The host was macOS ARM64 with CPython 3.12.16. The qualification used the committed application and tests. The previously supplied, untracked handoff document was outside the commit.

| Command | Observed result |
| --- | --- |
| `make test` | 235 unit and 26 contract tests passed. Cases include all five states, exact P0 source hashes/locators, unrelated policy version, null identity, collection gap, blank justification, missing/stale/future evidence, invalid references, migration from v5, retry after rollback and escaped HTML. |
| `make controls` | Both exports reproduced byte-for-byte across two independent SQLite databases. Eleven assessments cover CIS 5.2.2–5.2.5, NIST RA-5, SI-2, CM-6 and AC-6, and PCI 6.3.1, 6.3.3 and 11.3.1. The JSON sample hashes to `86f196a937e397d3a1f4d9a6c762f0b2535dd9b07843db2bf8f08cada4993071`; HTML hashes to `0113ab6ed3753bb83810fb1367fc1c4956d2a16d29051b2dfe9ca1bb9c6f0e6b`. |
| `.tools/venv/bin/python tests/integration/p6_native.py` | Replayed the real, retained P3 database on a disposable copy. At 00:04:06.372223Z on Nov 20, assessment `71f32955…` passed SI-2 and left PCI 6.3.3 under review. At 00:04:07.571290Z the recorded regression `b6ebf66a…` failed both. RA-5 passed at both cutoffs. Both unrelated-namespace controls were rejected. Full IDs are in the [P3 record](results/p3-qualification.json). |
| `make check` and `.tools/venv/bin/python -m compileall -q app scripts tests` | Passed. |
| Fresh `git archive` of the same revision, `uv venv --python 3.12.16`, `uv pip sync --require-hashes` against requirements-dev.lock, editable install with `--no-deps --no-build-isolation` | All 261 offline tests and document checks passed. The freshly generated JSON and HTML had the same SHA-256 hashes as the samples. |

The S10 report entry point is implemented, locally verified and integration-qualified on this profile. The handwritten fictional Pod requests host PID sharing and receives a technical failure. A disabled host IPC setting without a corroborating admission denial yields insufficient evidence. Historical P5 observations retain their source revision and synthetic observations retain their labels. S10 replays recorded facts and exercises the actual SQLite/CLI path. It does not certify an organization or repeat the P5 cluster integration.

[PR #15](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/15) is open for owner review. Owner acceptance, merge authorization and merged-revision verification remain outstanding. The full P7 demo and baseline evaluation remain open separately.

## Hosted release gate follow-up

At `563247c`, both the [push run](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/actions/runs/48235304477) and [PR run](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/actions/runs/48235313020) passed the offline tests and failed the final real release gate. Both scans of the original Alpine 3.24.4 digest returned `deny / BLOCKED_SEVERITY`.

The CI positive fixture now has its own immutable pin, Alpine 3.25.0 ARM64 manifest `sha256:ca854714302d4ae20c984954864dd1e314230ddbf2164d78300429d975f9c306`. A digest-preserving pull and push to a temporary loopback registry followed by the public policy evaluation returned `allow / POLICY_SATISFIED` on December 9 at 05:24:29 UTC. The real scan inventoried 16 packages, with DB updated at 01:22:29 UTC. Trivy warned that its built-in EOL list lacked the new minor version. The downloaded vulnerability DB identified Alpine 3.25 as an Alpine SecDB source, and the [publisher's 3.25 main advisory feed](https://secdb.alpinelinux.org/v3.25/main.json) was available. Policy hash `705f2343e630f1ccf460ab25c5522972585abffb43f11d23f96eeffa6700a7a8` applied with zero exceptions. Subsequent changes in vulnerability intelligence can legitimately deny this fixture.

All 261 offline tests passed after the pin change. Both files generated by `make controls` matched the published S10 samples byte-for-byte. Hosted CI now checks both sample comparisons explicitly before running the live release gate.

The owner authorized merge after the hosted checks passed at c894304. PR #15 merged as 1bff974. The [merged-revision verification](p7-ledger.md) passed and issue #7 is closed.
