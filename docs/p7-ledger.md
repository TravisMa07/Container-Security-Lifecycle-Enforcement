# P7 evaluation ledger

The owner authorized the P6 merge and continuation into P7. [PR #15](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/15) merged as 1bff974c317f85a21e493dc194eeade4adec04e5. On that exact main revision, `make test` passed 235 unit and 26 contract tests, `make check` passed, and `make controls` reproduced both published exports byte-for-byte. The native P3 database replay passed the verified, regressed and unrelated-scope cases. [P6 issue #7](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/7) is closed. [Hosted CI on merged main](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/actions/runs/48236359142) also passed.

## Paired Job capture experiment

This first [P7 item](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/8) compares periodic and continuous observation of the same API-assigned Job UIDs in one new namespace. Base revision is the P6 merge above. The expectations author owns the [design](p7-design.md) and contract tests. The scorer author owns measurement code and focused unit tests. The runner author owns the Kind experiment. The integration owner runs the cluster experiment serially and owns the shared contracts, environment, publication and status. The remaining P7 acceptance gates are listed in the design.
