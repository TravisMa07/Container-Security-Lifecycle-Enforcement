# P5 local release gate

P4 merged at f81309a. At that clean revision 204 tests, document checks and the full fresh Compose/build/push/scan/Kind/Cosign qualification passed. The local run evidence is in .local/p4/csle-p4-f4e60248a7/result.json. Issue #5 closed on merge.

P5 issue #6 starts in [draft PR #14](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/14). Expectations froze at 2278357. One contributor owned strict policy loading and exceptions; another owned pure evaluation. The parent integrated the CLI, executed real scans and retained the [qualification result](results/p5-release-gate.json). The initial CLI rejected the policy command. Twenty field-validation failures and eight decision tests exposed missing behavior before implementation. The wrong registry, failed acquisition and mutable-tag regressions exercise the CLI entry point.

At clean d90f3d296495e3e55935de7b2f1f6af9042515fc, 204 unit and 17 contract tests passed, as did documentation and compilation checks. Independent read-only review repeated the 17 release-specific tests and found no blocking issue within the fixed local profile. The real integration used the host ARM64 Trivy executable and independent OCI resolution, retaining original scan/DB identities.

| CLI input | Observed outcome |
| --- | --- |
| Pinned patched fixture under the default policy | allow, POLICY_SATISFIED; the one MEDIUM finding is within that policy |
| Original pinned fixture under a versioned policy also blocking MEDIUM | deny, BLOCKED_SEVERITY |
| Registry outside the allowlist | deny, REGISTRY_NOT_ALLOWED |
| Allowed loopback registry with no listener | review_required, SCAN_UNAVAILABLE |

The branch is qualified for the release-evaluation item. The CLI never reads a signing key and accepts no prior scan as an evaluation input. Its output can inform subsequent work; a caller-selected policy alone cannot authorize a signer. P5 still needs authorized issuance, independent verification, the CI gate and the actual Kyverno admission/revocation/failure suite.
