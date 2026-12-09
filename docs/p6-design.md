# P6 technical evidence report

The report answers eleven technical questions about one named workload and image at a fixed observation cutoff. The fictional payment workload exercises the public report command with SQLite and frozen evidence. A report documents scoped evidence and outstanding review. It does not certify compliance. P7 owns the broader demo, baseline measurements and fresh-clone evaluation.

## Control selection and independent expectations

The [publication review](framework-sources.md) and its [source identities](results/p0-framework-source-review.json) establish the editions, locators and limits below. The tests derive their expected states from those sources, [the product contract](../HANDOFF.md) §§5.6 and 9, and the existing [v1 evidence contract](../contracts/v1/compliance-evidence.schema.json).

| Control | Technical question and limit |
| --- | --- |
| CIS 2.1.0 5.2.2 | For the selected Pod, do normal, init and ephemeral containers avoid privileged execution, and does evidence show the restriction operating in scope? A privileged container is a scoped failure. |
| CIS 2.1.0 5.2.3 | Do the selected Pod and effective policy restrict sharing the host PID namespace? |
| CIS 2.1.0 5.2.4 | Do the selected Pod and effective policy restrict sharing the host IPC namespace? |
| CIS 2.1.0 5.2.5 | Do the selected Pod and effective policy restrict host networking? |
| NIST Rev. 5 release 5.2.0 RA-5 | Is there a current, digest-bound vulnerability scan for the asset? Scheduling and organizational monitoring require separate review. |
| NIST SI-2 | Does scoped replacement and rescan evidence support remediation? A stopped workload cannot establish a fix. Vendor timing and change management require review. |
| NIST CM-6 | Do the versioned workload settings and admission evidence support the scoped baseline? Organizational baseline approval requires review. |
| NIST AC-6 | What restricted privileges are evidenced for the selected workload or collector? Access necessity and other identities require review. |
| PCI DSS 4.0.1 6.3.1 | Is there a vulnerability inventory for the selected image? Entity risk ranking and coverage require review. |
| PCI DSS 4.0.1 6.3.3 | Is there scoped replacement and rescan evidence relevant to patching? Vendor release dates, entity risk ranking and applicable patch deadlines require review. |
| PCI DSS 4.0.1 11.3.1 | Is there current scan or rescan evidence for the selected image? CDE coverage, internal network scanning, cadence and assessor independence require review. |

The four CIS recommendations are manual Level 1 checks on the reviewed Kubernetes 1.35.10 profile. Show the policy's effective scope, exemptions, and the observed settings including container types where relevant. A technical pass still carries the manual assessment limit.

## S10 oracles frozen before evaluator code

| Input condition | Required observable outcome |
| --- | --- |
| Fresh, positively identified asset, sufficient evidence and the scoped procedure succeeds | `pass_technical_check` with references and the technical scope. |
| Fresh scoped observation shows a prohibited setting | `fail_technical_check` with the adverse evidence visible even when other organizational questions are outstanding. |
| Adequate supporting observations but an organizational decision is outstanding | `requires_review`, with the specific outstanding fact. |
| Required observations missing, stale or future-dated, identity unresolved, or a relevant gap undermines coverage | `insufficient_evidence` for the unsupported conclusion. Preserve observed timestamps, unknowns and gaps. |
| Reviewer records a scoped inapplicability judgment and rationale | `not_applicable_with_justification`, with reviewer and rationale retained. Missing justification cannot earn this state. |
| No Pod violates the condition, but evidence of enforcement or exceptions is missing | No positive enforcement conclusion. |
| Altered evidence bytes, a dangling declared reference, inconsistent asset binding, or edition drift | Reject invalid input or withhold the affected conclusion. Never substitute an unrelated observation. |
| Same bundle, database evidence and UTC assessment time, twice | Stable evidence IDs, SHA-256 hashes and decisions; JSON and HTML describe the same results. |
| Untrusted text containing HTML markup | Show escaped text in the readable report; it must not create an active element. |

Each result carries or resolves source/edition and source-review identity, versioned technical procedure, time, scope, applicability, evidence identities/hashes and observation times, reviewer and limitations. Release mappings identify the official publisher and reviewed locator. Exports identify the fictional workload, say explicitly that the report does not certify compliance, and omit aggregate compliance scores. Synthetic examples retain their provenance. Prior integration evidence remains attributed to its original revision. No signed statement, release decision or enforcement action is produced by reporting.

## Frozen fictional payment case

Use the P5 qualified namespace and immutable digest as historical context at 2026-11-28T03:26:00Z. Label the authorship of the fictional Pod settings and review decision separately from the recorded P5 facts. The same digest alone cannot bind a Pod to a namespace policy.

| Controls | Expected state in sample | Independent reason |
| --- | --- | --- |
| 5.2.2, 5.2.5 | pass_technical_check | The fictional Pod avoids privileged containers and host networking. P5 observed matching denials in its tested namespace. |
| 5.2.3 | fail_technical_check | The fictional Pod uses host PID sharing. |
| 5.2.4 | insufficient_evidence | The Pod disables host IPC, but the sample lacks corresponding enforcement evidence. |
| RA-5 | pass_technical_check | The recorded fresh executed scan identifies the immutable image. |
| SI-2 | not_applicable_with_justification | A named fictional reviewer documents why the specific replacement procedure is outside this case. The decision applies only to that procedure. |
| CM-6, AC-6 | pass_technical_check | The bounded host-network and privilege procedures have both a scoped settings observation and a corresponding denial. Corporate baseline approval and access necessity remain manual. |
| 6.3.1, 11.3.1 | requires_review | The recorded scan supports part of each procedure. Entity ranking, cadence, coverage and independence remain unresolved. |
| 6.3.3 | insufficient_evidence | The case lacks evidence of scoped remediation and rescan. |

A valid empty dossier emits eleven insufficient-evidence rows. The CLI accepts `--db`, `--bundle`, `--as-of` and `--format` on the report entry point. The database may initially be empty. For this profile, evidence older than 24 hours is stale. A matching timestamp and fresh source identity establish only the report's explicitly bounded procedure.
