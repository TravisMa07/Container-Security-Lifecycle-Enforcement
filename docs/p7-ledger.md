# P7 evaluation ledger

The owner authorized the P6 merge and continuation into P7. [PR #15](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/15) merged as 1bff974c317f85a21e493dc194eeade4adec04e5. On that exact main revision, `make test` passed 235 unit and 26 contract tests, `make check` passed, and `make controls` reproduced both published exports byte-for-byte. The native P3 database replay passed the verified, regressed and unrelated-scope cases. [P6 issue #7](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/7) is closed. [Hosted CI on merged main](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/actions/runs/48236359142) also passed.

## Paired Job capture experiment

This first [P7 item](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/8) compares periodic and continuous observation of the same API-assigned Job UIDs in one new namespace. Base revision is the P6 merge above. The expectations author owns the [design](p7-design.md) and contract tests. The scorer author owns measurement code and focused unit tests. The runner author owns the Kind experiment. The integration owner runs the cluster experiment serially and owns the shared contracts, environment, publication and status. The remaining P7 acceptance gates are listed in the design.

The expectation freeze is b94d5c3. A runnable snapshot-only implementation scored the frozen ephemeral cohort as (support 2, periodic 0, watch 0). The independent oracle requires (2, 0, 1) because one missed-by-poll UID occurs in historical watch events. The focused `.tools/venv/bin/python -m unittest discover -s tests/contract -p test_p7_baseline.py -k each_known_uid -v` failed on this difference. The original console log is retained locally at `.local/p7/paired-red.log`.

The completed scorer passed the three independent contract cases and three focused unit tests. In a fresh checkout of 08b0ff558e378d06cdddf6ce914583b499c95ed8 on macOS ARM64, a new CPython 3.12.16 environment installed from requirements-dev.lock with hash verification passed all 238 unit and 29 contract tests. Document integrity and compile checks passed. The capture runner used this checkout with the explicit kubeconfig of the existing project Kind cluster. This verifies starting a new observer against an existing qualified lab. Full infrastructure provisioning from a fresh clone remains a separate P7 gate.

## Observed paired capture on Kind 1.35.10

From that same clean checkout, `.tools/venv/bin/python tests/integration/p7_capture.py --kubeconfig PATH` ran against the retained loopback project cluster on December 9, 2026. The [capture receipt](results/p7-job-capture.json) records the create-response UIDs, snapshots, event IDs and times. The [calculated metrics](results/p7-job-metrics.json) reproduced exactly with the standalone scorer. The receipt file SHA-256 is `da3935f0c5c76c17a632634fdd25d3f2b0383755ea12979cb9af83ef35187430`.

| Controlled cohort | Creation truth | Periodic UID capture | Watch UID capture |
| --- | ---: | ---: | ---: |
| Jobs completed and removed by TTL between the two polls | 3 | 0/3 | 3/3 |
| Completed Job retained through both polls | 1 | 1/1 | 1/1 |

The two complete Job lists started 60.001 seconds apart. The watcher retained 22 Job events. Each ephemeral UID had completion and deletion evidence. After shutdown, reading `InventoryStore.observations` for the recorded namespace and UIDs showed six watch observations per ephemeral Job and four for the control, all linked to the pinned desired image. The Job coverage window had zero recorded gaps. One intentionally timed interval supports these counts only.

The combined Python harness and collector consumed 0.420 process CPU seconds over 62.310 seconds, peaked at 54,706,176 bytes RSS and grew the SQLite file from 126,976 to 565,248 bytes. The seven-kind collector made 7 initial list and 112 watch attempts across the run. The Job-only baseline made 2 list attempts. These totals cover different scopes and do not compare their per-Job efficiency. Individual observation delays appear in the metrics with their timestamp-resolution caveat. No latency percentile is claimed. The project-labeled namespace, retained control and private evidence were preserved.

This qualifies the paired S1 capture item on the supported host. The other scenario reruns, recovery, baseline comparisons, full fresh-clone infrastructure demo and phase-wide acceptance remain open in [issue #8](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/8).

## S2 scale-to-zero evaluation

The owner authorized PR #16 to merge. Its merge revision 11cca3bb41f54ced29a8b4ebda69dd4a9073cb27 passed 238 unit and 29 contract tests and document checks. Running the Job capture scorer against the published receipt reproduced the checked-in metrics byte-for-byte. [Hosted CI on the merge](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/actions/runs/48237404614) also passed. This closes the first P7 item.

The second item uses that merge as its base. The expectations author owns the independent scale-to-zero design and contracts, the runner author owns the real Kubernetes experiment, and the scorer author owns comparison and negative validation. The integration owner owns the digest-preserving loopback mirror, CI and serial live qualification. P7 remains open under issue #8.

Expectation freeze fb94290 precedes scorer, runner and fixture mirror implementation. The focused contract case `-k live_and_still` failed on the initial Pod-only comparator. Its scaled-zero periodic result had zero true positives and one false negative for configured exposure, where the controlled desired reference requires one true positive. The test kept support at one. The command was `.tools/venv/bin/python -m unittest discover -s tests/contract -p test_p7_scale.py -k live_and_still -v`; private output is in `.local/p7/scale-zero-red.log`.

The first live attempt at ce59b2e failed before scanning or creating Kubernetes workloads. Docker Desktop could not push to an ephemeral loopback port. Repeating the mirror alone reproduced the refusal even after the host received a successful registry response. The same immutable image pushed and resolved on the project's qualified loopback port 15120 after a Distribution readiness check. The default runner now uses that port and fails on a collision. The explicit scan-reference option can reuse an operator-selected loopback mirror. No security policy or scoring expectation changed.

At 11ae626 the real assessments and both exposure classifications passed. Receipt inspection found empty truth-list resource versions in kubectl's formatted list output, although the object versions and independent periodic list versions were present. The final run reads the namespaced API list directly and requires a nonempty resource version and complete membership for each truth list.

### S2 qualification

On December 9 the clean application revision fd5da0925a3ef0b8911c5840de3a9aad155b4c21 passed the live experiment on the existing Kind 1.35.10 lab on macOS ARM64. The dedicated checkout used CPython 3.12.16, a fresh hash-locked environment, and a hash-verified Trivy 0.76.2 executable. The command was `.tools/venv/bin/python tests/integration/p7_scale.py --kubeconfig PATH`. It started a new loopback mirror, scanned the original pinned ARM64 manifest, created a new namespace and Deployment, and scaled that UID alone to zero. The mirror and run-owned tag were removed. The scaled-down Deployment and private evidence were retained.

Trivy scanned at 05:42:15 UTC. The selected finding was CVE-2026-95692 in libcrypto3 3.5.9-r0. The [receipt](results/p7-scale-zero.json) includes the manifest, scanner and DB hashes, true and periodic list resource versions, runtime identities, scope, assessment IDs and timestamps. The [offline metrics](results/p7-scale-metrics.json) reproduced byte-for-byte. The receipt file SHA-256 is `8a0699e083152ffa43b69f9bd0d2c56325cde67c2c9468a778c8d4d1aaa73e7d`.

| Independent Kubernetes truth | Periodic inventory | Watch assessment | Finding remediation |
| --- | --- | --- | --- |
| One ready, running container at the selected digest | running | running | open |
| Zero Pods, same Deployment UID and desired digest | configured_not_running | configured_not_running | open |

For each method and each represented exposure class, support was 1, with one true positive and zero false positives or negatives. The engine produced 0 false closures across 2 assessments, and validity remained under investigation at both points. The periodic method supplied exposure only. These results describe two stable observations of a single finding. They do not measure fleet accuracy.

At this revision all 242 unit and 32 contract tests, document checks and Python compilation passed. Hosted CI replays both public P7 receipts. [PR #17](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/17) contains the S2 item and awaits owner review. S3/S4 replacement and regression, S5 restart and the remaining phase-wide work stay open under issue #8.

### Bounded inventory scan reuse

PR #17 merged at 45b4ebe under owner authorization. Its [merge CI](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/actions/runs/48238982617) passed. S2 is merged. P7 remains open.

The inventory CLI now accepts an optional reuse interval of 1–86400 seconds. It resolves immutable OCI bytes on each request and checks the scanner executable, version, metadata hash, database content hash, database next update, age and stored evidence integrity. Policy evaluation and signing each execute a fresh scan.

The frozen contract at fa547e7 failed because the matcher was missing. At 4871953 the scoped test, all 243 unit and 32 contract tests, and document checks passed. A fresh macOS ARM64 checkout completed `make bootstrap`. Two inventory requests with a 300-second interval used the same new loopback mirror and SQLite database. The first executed Trivy against the original locked Alpine ARM64 manifest. The second reused scan `sha256:4192cf14af76a6c58811e3c75fc6fad287178f2a4ae975b1068631fada80e580`. One of two requested scans avoided scanner execution in this fixture. The pinned scanner database reported an update at 2026-12-09T01:22:29Z. No release decision was requested. Different references, changed database or executable identity, an expired interval, future timestamps and imported evidence fail the independent reuse controls.

### Full demo qualification in progress

PR #18 merged at deae936 under the owner's P7 merge authorization. The fresh-lab, lifecycle and supply expectations were frozen at 6320135 and 2b2dba8. The lifecycle scorer initially returned zero correct exposure decisions on four correct labels and zero measured downtime for a known interruption. The lab and supply controls initially failed to import their missing implementation modules. A legacy service validator also failed to resolve the registry on the new run-owned network. The updated focused tests passed. The scoped designs describe the independent controls for [provisioning](p7-lab-design.md), [rollout and recovery](p7-lifecycle-design.md) and [registry and admission](p7-supply-design.md).

A new ARM64 checkout bootstrapped the pinned toolchain and built a unique Kind node image from the upstream checksum-verified Kubernetes archive. The first network creation failed because Docker's default pools were exhausted. No existing network was removed. Revision 874759a selects an unused private subnet and Docker verifies allocation. A second run validated the exact node image ID and brought up a new cluster.

The Alpine primary CDN returned HTTP 404 for the historical APK inputs. Early diagnostic runs used privately retained, hash-checked packages. The reproducibility gate requires matching package bytes from a newly prepared context. These setup observations alone do not qualify the full demo.
### Rebuilding the patched fixture from fresh inputs

The primary Alpine CDN returned HTTP 404 for the fixed libcrypto3 and libssl3 revisions. At d48d65e a new empty package directory fetched both signed APK files from the fallback mirror. Their hashes matched the original pinned recipe. The build used a new context, Docker's no-cache option and the locked ARM64 base. Loading the resulting archive produced the pinned manifest identity `sha256:06fc10cde2cc1bf9a4860b7cc68aa844a72cd0af4fec6ef9e7da10842e3375ed`. The fixture helper removed its temporary local tag and verified absence. The experiment exercised package acquisition, build, load and tag cleanup on macOS ARM64. Registry push and the scenario-wide demo have separate gates.

The frozen download test failed on the primary 404 before the fallback existed. The tag tests initially failed to import the missing ownership guard. At d48d65e all 248 unit and 32 contract tests and document checks passed. The guard rejects a pre-existing tag, preserves a replaced tag and cleans up after a failed push. The fallback accepts the original pinned package bytes only. Mirror retention can change.

### Integrated S1–S14 run and scoped reset

[PR #19](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/19) merged at 26cafc5. The merged revision passed 248 unit and 32 contract tests, document checks and both golden report comparisons.

Floci created its pinned Distribution sidecar on Docker's default bridge before connecting it to the run network. The original single-network guard correctly stopped before any scenario workload. Revision 092e214 verifies the exact built-in bridge ID and the run network, named service, pinned image and private mount. Reset removed the owned node, Floci, Distribution, network and run tag. The next cluster had a different Kubernetes node UID. No unrelated network or kube context was modified.

On the replacement lab, revision 2bc396e ran all fourteen scenarios on Kind v1.35.10 with four available Kyverno deployments. The empty package cache fetched both retired APKs and reproduced the pinned patched ARM64 manifest. The [public summary](results/p7-demo.json) retains immutable inputs, artifact hashes, timings and decision diagnostics. Replay with `.tools/venv/bin/python scripts/p7_verify_demo.py docs/results/p7-demo.json`. The live suite checked private raw receipts, registry bytes, cryptographic signatures and Kubernetes API responses. Offline replay checks the recorded public claims.

| Experiment | Observed result |
| --- | --- |
| S1, S2 | Watch captured 3/3 TTL-deleted Jobs and periodic inventory 0/3. Both captured the retained Job. Both methods classified both scale checkpoints correctly. The finding remained open at zero replicas. |
| S3, S4 | All four controlled remediation and exposure classifications matched expectations. Regression linked to the prior scoped verification. Zero false closures in four assessments. |
| S5, S11 | A Job created and deleted during observer downtime remained unknown. The retained Job appeared in the new snapshot. Measured downtime was 3.369 s, the recorded gap was 7.720 s, and restart-to-convergence was 0.277 s. Replaying an event preserved membership, checkpoint and counts. Two imports inserted one scan. Two inventory requests executed one scan. |
| S6–S9, S12, S14 | All two expected allows and five expected denials matched stabilized API observations. The benign image's raw scanner report contained zero vulnerabilities. Both the permitted Pod and signed approval matched its locked digest. The patched ECR image also matched its independent scan and kubelet runtime digest. Missing scanner and stale database produced review-required decisions. |
| S10, S13 | Independent SQLite stores produced identical JSON and HTML reports for eleven scoped mappings. Retargeting a registry tag produced a different scan and failed verification under the prior approval. |

The S1 Python process used 0.462 CPU seconds in 64.153 elapsed seconds and peaked at 46,006,272 bytes RSS. SQLite grew from 126,976 to 606,208 bytes. The collector attempted 119 requests across seven resource kinds. Periodic Job inventory made two list requests. These costs include harness overhead and describe a single local workload. The scenario runner, offline verifier and pinned fixtures passed 259 unit and 35 contract tests. Independent one-command fresh-clone reproduction is tracked separately.

### Merged scenario-suite verification

The owner authorized P7 merges after passing acceptance gates. [PR #20](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/20) merged at 6fc936aacb9a2ca0b7c8f1032a16ed2131ff9b62. On that merge revision all 259 unit and 35 contract tests, document checks and public-summary replay passed. Both payment report exports matched the checked-in bytes. [Hosted CI on merged main](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/actions/runs/48241345762) passed the pinned scanner and release gate as well.

### Independent fresh-clone reproduction and phase acceptance

On December 9, 2026 a separate clean clone at 71be5e92197fc2dc3e392591218358fd1beda0f3 bootstrapped dependencies and ran the documented commands below. Its application, runner, build, infrastructure and test sources match merge 6fc936a. The checkout used fresh project directories, a newly built node from the locked upstream inputs, a new private subnet, an empty APK cache, a fresh Trivy database and a new development signing identity. Docker Desktop's shared image and build caches were available. The patched fixture build explicitly disabled Docker build cache.

```sh
make bootstrap
make demo RUN_ID=00dec0900004 P7_PRIVILEGE_FLAG=--allow-privileged-local
make down RUN_ID=00dec0900004
```

The [second public receipt](results/p7-fresh-clone.json) passed S1–S14 and offline replay. It records all five suite timings, hashes, input digests, raw denominators and measured observer costs. Four rollout classifications were correct with zero false closures. All seven stabilized admission decisions matched, and the signed runtime digest matched the release fixture. The observer missed one workload during a measured 4.146-second outage and converged 0.302 seconds after restart. The recorded conservative gap spanned 8.298 seconds. The control dossier reproduced the eleven technical assessments in both formats. The two experiments have separate scan, workload and signer identities.

The run returned exit 0, followed by exit 0 from verified teardown at 06:13:05 UTC. Earlier in the same qualification, reset replaced the run-owned lab with a distinct node UID and the repeated teardown of the removed lab succeeded. Private receipts and databases remained available. Secrets and private evidence stayed outside Git.

The P7 implementation and integrated suite merged in PR #20. The owner authorized P7 merges conditional on passing gates. This closure record satisfies the remaining supported-host reproduction and cleanup gates. P0–P7 technical acceptance is complete for the documented local profile. The [limitations](limitations.md) describe the scanner allowlist, observation scope, emulator, demo signing and platform boundaries.
