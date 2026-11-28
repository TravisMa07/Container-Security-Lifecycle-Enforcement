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

## Signed approval and admission closure

Closure expectations froze at 40aaa09. Separate contributors owned the issuer/verifier, admission renderer and real admission harness. The parent integrated the CLI, demo keys, hosted CI and serialized real Kind runs. The existing v1 predicate schema identifies the product type, digest, scan and policy hashes, timestamps, signer, evidence and reason codes. Local trust independently pins the active policy hash, PEM fingerprint, maximum lifetime and assessment ID. Each attempt consumes a fresh ID in the private issuer directory.

Clean `3546ad1e47e4c153d023c6332ec78f1117cc82d0` passed all 232 offline tests (215 unit and 17 contract) in the development and fresh hash-locked environments. `make policy-test` passed all 29 real scenarios against Kubernetes 1.35.10, Kyverno 1.20.0, Cosign 3.1.4 and the retained Floci registry. The [qualification record](results/p5-admission-qualification.json) includes the exact predicate, digest, scan evidence identifiers, case outcomes, runtime identity, and private log hashes. A separate real CLI check returned the same predicate from issue and independent verify. The cluster suite applied the output of the public admission-render command.

| Acceptance area | Observed evidence |
| --- | --- |
| Issuer evidence | A fresh passing scan produced a signed approval. A stale-DB policy and an unreachable scan source both prevented issuance. Imported reports and caller clocks are absent from the issuer interface. |
| Signature and active policy | Independent verification and admission rejected unsigned, other-key, other-digest, modified-predicate, modified-signature and retired-policy fixtures. Authenticity was checked before introducing controlled integrity faults. |
| Scan content and time | Missing scan/DB times, old scan/DB times and malformed report hashes failed. A renewed active approval passed first and failed at its actual expiry with the policy unchanged. |
| Runtime and revocation | A signed hardened Pod ran at the approved digest. A changed active assessment rejected a new admission while the original Pod remained running with the same UID. Containerd reported a previously cached repository alias for identical bytes. |
| Separate hardening | Signed privileged, host-network, hostPath, root-UID, escalation and unsafe init-container capability cases were denied by native admission rules. |
| Availability | An actual registry connection refusal denied the protected request. The API server denied it when the namespace-only verifier-route clone referenced an absent Service, and accepted it again after restoration. The shared verifier stayed online. |
| CI | The read-only Ubuntu job copied the vetted immutable ARM64 fixture and executed the actual Linux x86-64 Trivy binary and policy evaluation. The CI gate returned allow at be54d47. [PR run](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/actions/runs/46102414003) and [push run](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/actions/runs/46102408668). |

The first privileged test request combined incompatible Kubernetes flags and was rejected by API validation before reaching the policy. The corrected request produced the explicit privileged-policy denial. At 266c320 the stale-scan case was denied by the exact predicate binding before Kyverno evaluated the timestamp check. Moving the specific time rules ahead of full predicate equality retained binding and demonstrated the intended expiry and freshness failures. Initial red unit evidence and both failed cluster runs were retained. Independent review of the issuer, renderer and CI found no blocking issue within the local trust boundary; the final time-rule ordering was exercised in the real rerun.

The [operator runbook](p5-runbook.md) documents rollout, strict cache behavior, non-eviction and namespace recovery. This is a local-key, single-approved-image lab profile. Namespaces, test policies, registry objects, logs and private keys were retained locally. All P5 technical gates passed on the branch. Owner integration and verification on a merge commit remain separate.
