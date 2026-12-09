# P7 scale-to-zero evaluation

Base `11cca3b` includes the paired Job capture experiment. S2 measures a different question: can both observers distinguish an image that is running from the same image still configured for use after its Deployment scales to zero? This is one workload, one selected digest-bound Trivy finding, one namespace and two observation points. The [product contract](../HANDOFF.md) §§5.4, 6 and 13 and the [P3 lifecycle design](p3-design.md) define the expected states.

## Independent acceptance cases

| Controlled input | Expected observation and decision |
| --- | --- |
| A newly created Deployment requests one replica of a pinned image. Its Pod reaches Running with the expected resolved runtime image and a running container. | Record the independent Kubernetes observation and the immutable subject. Both periodic and watch/reconcile methods should report `running`. The selected finding retains its recorded validity and remediation is `open`. |
| The same Deployment UID scales to zero. The desired template still names the same digest. An independent complete namespace Pod list shows no Pods. | Both methods should report `configured_not_running`. The scanner finding remains tied to the same digest with the same validity. The lifecycle engine should retain `open` and the desired reference. A scale change cannot verify remediation. |
| A periodic conclusion disagrees with independently established truth, or a valid assessment misclassifies one point | Count the incorrect prediction against its predicted and actual classes. Keep both cases in the denominator. Expected precision and recall are 1/1 for each represented class only when both methods classify the two cases correctly. |
| The assessment spuriously declares scoped verification at a point with current affected references | Count one false closure for that assessment. Two eligible engine assessments define the denominator. The baseline has no remediation decision procedure and contributes no closure score. |
| No predictions or no truth for a class | Precision with zero predicted support or recall with zero true support is undefined (JSON null). Preserve numerators, denominators and support counts. |
| Malformed evidence, unrelated subject/scope, a missing phase, duplicate phases, incoherent timestamps, incomplete periodic coverage, or an unaccounted observation gap | Withhold qualification; no successful accuracy claim may be derived from partial or mismatched evidence. Retain actual uncertain predictions and gaps for diagnosis. |

The periodic observer uses fresh API lists of Pods and desired controllers at each stable checkpoint. Normalized watch/history assessment comes from the public CLI against this run's SQLite store. The API truth and periodic observations must not be derived from the engine's prediction. Record the create and scale identities, Pod runtime identity, template image, immutable scan and finding IDs, acquisition times, API resource versions and engine assessment IDs. Evaluate one digest-matched finding from a fresh executed scan; preserve scanner and DB identity separately. Deletion, scale-zero and absence of observations cannot establish a fix or a false positive.

The runner uses the guarded local Kind profile, a new project-labeled namespace, and only its own workload. Report only bounded technical evidence. These two deliberately selected observations do not estimate production accuracy, fix latency, retirement safety or fleet-wide exposure. Cluster recovery, replacement, regression and admission remain separately qualified scenarios.

## Run the experiment

From the qualified macOS ARM64 checkout, run `make p7-scale`. In a separate checkout with the pinned Trivy binary/archive and hash-locked Python environment, run `.tools/venv/bin/python tests/integration/p7_scale.py --kubeconfig PATH` with the project Kind kubeconfig. The default creates a temporary loopback registry on port 15120 using the project's pinned Distribution image and copies the pinned original Alpine ARM64 manifest by digest. The scan records its own Trivy and vulnerability database identities. Only the run-owned registry and its temporary local image tag are removed on exit. The project cluster, namespace, database and evidence stay available for inspection.

Use `.tools/venv/bin/python scripts/p7_scale_metrics.py RECEIPT.json` for offline replay. Precision is true positives divided by predictions for a class. Recall is true positives divided by actual cases for that class. The sample labels describe this workload at two stable checkpoints. The periodic observer has no remediation verdict, so its false-closure statistic is undefined.
