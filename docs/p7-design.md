# P7 evaluation and acceptance

P7 begins from accepted P6 merge `1bff974`. The first bounded item measures how many deliberately short-lived Job UIDs two observers capture during the same real Kind run. The [product contract](../HANDOFF.md) §§12–13 defines the full phase, including baseline, recovery and evaluation. The experiment below measures Job identity capture only. A scan of an image cannot supply a missing Job UID.

## First item: paired Job capture

Use one unique project-labeled namespace, an explicit project kubeconfig and the pinned fixture image. Start the existing watch/reconcile collector and establish known Job coverage. Create one retained Job before the first periodic list. After that list, create at least two short-lived Jobs with TTL cleanup. Schedule the second periodic list on a fixed elapsed interval independent of the collector, deletion state and expected result. Preserve the actual creation responses, digest, controller completion, deletion evidence, cutoff, sample times and membership receipts. Count each Job by Kubernetes UID. A retained completed Job is a valid control.

| Evidence available | Independent expected result |
| --- | --- |
| An ephemeral Job completes and the TTL controller removes it between the two successful periodic snapshots | Absent from periodic membership. A Job watch event carrying the same UID counts as capture. The history remains after deletion. |
| A retained Job exists at both periodic snapshots in the same namespace | Both methods capture its UID exactly once. Its support is reported separately. |
| A Job emits several watch events or survives multiple periodic snapshots | Counts once per method. Compute first-observation delay separately for each method and UID. |
| A UID occurs in the truth manifest but in neither observer | Remains in the denominator and is explicitly missed. Never silently discard it as a failed experiment. |
| Creation identity is duplicated, a snapshot is incomplete, required timing is inconsistent, or Job observation coverage has a gap | The run cannot qualify a complete paired comparison. Preserve the receipts and failure. A later list cannot create unseen history. |
| An ephemeral Job survives into a real periodic list | Credit its observed UID to the baseline. Record that the designed between-polls scenario missed its timing gate. |
| Several Jobs are measured in one deliberately timed interval | Publish counts, denominators, matched/missed identities and individual latencies. A population capture rate or tail-latency claim requires additional independent evidence. |

The truth set comes from the API create responses, independently of observed membership. Both methods use the same image and namespace. The periodic-only measurement reads complete Job lists without watch history; the system measurement reads persisted Job watch events from the same interval. Preserve actual wall-clock and polling cadence, deduplicated UID support and gaps. A failed command, missing observation or undefined ratio cannot be turned into a zero. Local evidence remains private except bounded sanitized results. Teardown may address only new run-owned objects whose identities and ownership are verified. Existing cluster contexts, namespaces and shared resources are outside the cleanup scope.

## Remaining phase acceptance matrix

Each row requires an identified input digest, scenario setup, independent expected outcome, negative control and a timed evidence reference on the tested revision. Earlier qualification provides a reference outcome. Reruns belong to P7's supported-host evaluation.

| ID | Scenario and independent comparison |
| --- | --- |
| S1 | TTL Job disappears between lists while a retained control persists. Compare captured UIDs to creation truth. |
| S2 | Scale Deployment to zero. Desired digest remains configured after running Pods disappear; no false closure. |
| S3 | Replace a vulnerable digest in scope. An old reference elsewhere prevents verification; a fresh complete replacement plus matched rescan supports it. |
| S4 | Reintroduce the old digest after verified replacement. Link the new regression to the original verification. |
| S5 | Stop the watcher, mutate resources, restart. A fresh snapshot recovers present state; preserve unknown history inside the gap. |
| S6 | Submit unsigned, wrong-digest or stale evidence for a protected admission. Capture an explicit denial; compare a valid approval. |
| S7 | A current digest-bound approval permits admission. Verify observed runtime identity; compare a revoked approval on the next request. |
| S8 | A privileged signed Pod is denied while a permitted hardened Pod with the same approval is admitted. |
| S9 | Match Floci registry push, clean pull, Trivy and workload identities. Wrong digest or unsupported scan API cannot establish a registry scan. |
| S10 | Replay the fictional dossier in two stores. Match frozen hashes and manual, missing, failing, passing and justified exclusions. |
| S11 | Replay scanner imports and workload events. Counts remain stable for duplicates while distinct observations remain visible. |
| S12 | Benign workload and image retain their actual scan and admission outcome. A missing scan cannot establish clean status. |
| S13 | Retarget a mutable tag. The new digest has an independent finding and trust history. |
| S14 | Scanner outage or stale vulnerability database blocks a release decision. A fresh qualified scan serves as the positive control. |

P7 also owes exposure precision/recall with support, remediation/regression and false closure counts, admission false allow/deny counts, recovery and gap durations, CPU/memory/API load, storage and duplicate scan avoidance. The fresh-clone run, verified cleanup, readable demo runbook, sample reports/screenshots and platform limits remain gates under §17. A paired capture result alone does not establish any of those outcomes.

## Run and replay the first experiment

On the supported local Kind 1.35.10 profile, run `make p7-capture` from the checkout with its qualified project kubeconfig. A separate checkout can run `.tools/venv/bin/python tests/integration/p7_capture.py --kubeconfig PATH` with the explicit kubeconfig for the existing project cluster. Use the pinned Python environment from `make bootstrap` or the hash-locked development dependencies. The run creates a private evidence directory under `.local/p7/capture/`. Preserve the bundle for replay and keep credentials, SQLite and private logs outside Git.

Use `.tools/venv/bin/python scripts/p7_metrics.py RECEIPT.json` to calculate the counts from a saved receipt without contacting Kubernetes. This item measures UID capture and the first observation delay. Job creation timestamps reflect API server clock precision, including whole-second rounding. Client observation times include transport and collection overhead.
