# Phased implementation and acceptance plan

All phases collectively define MVP. No phase is complete merely because code or documentation exists. Repository creation and P0 qualification are complete; PR#9 is merged at `eb54a6d`. Each further implementation item uses a linked PR.

| Work | Scope and dependency | Required observable acceptance | Status |
| --- | --- | --- | --- |
| Foundation | Preserve handoff; instructions, ADR, threat model, host discovery, repo hygiene | Full handoff preserved; docs links valid; no committed credentials; public remote and pushed SHA verified; phase issues and item-PR workflow prepared | Repository-ready; [evidence](implementation-ledger.md) |
| [P0](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/1) | Resolve exact compatible tools, image digests, architecture, risk and control-source reviews | Real Kind + Kyverno + Floci/OCI + Trivy + Cosign smoke results; failures/workarounds recorded; license and source decisions explicit | Merged; original source gate satisfied; [final evidence](results/p0-final-qualification.json) |
| [P1](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/2) | Typed v1 contracts, SQLite migrations, CLI, digest-bound Trivy ingestion; depends on contract freeze and P0 scan path | Real pinned image scan; reimport idempotency; malformed/oversized input rejection; stable JSON/exit codes; raw report hash and scanner/DB provenance | Merged; [evidence](results/p1-qualification.json), [ledger](p1-ledger.md), [merged PR#10](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/10) |
| [P2](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/3) | Watch/list/reconcile all specified kinds; depends on P1 | S1/S2/S5/S11: deleted Job history, scale-zero reference, reconnect/410/restart, gaps and duplicates; UID reuse and owners | Merged; [evidence](results/p2-qualification.json), [ledger](p2-ledger.md), [merged PR#11](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/11) |
| [P3](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/4) | Pure correlation/remediation; depends on P1/P2 | S3/S4/S12/S13: multi-namespace remaining refs, patched replacement, regression, mutable tags, unresolved runtime IDs, partial inventory and stale evidence | Merged; [evidence](results/p3-qualification.json), [ledger](p3-ledger.md), [merged PR#12](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/12) |
| [P4](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/5) | Mandatory Floci ECR adapter; early feasibility in P0, full slice after P1/P2 | S9: create/list/describe repo and images; push/clean pull; actual Trivy scan; same manifest/platform digest in registry/scan/Kind; explicit emulator provenance | Merged and verified at f81309a; [evidence](results/p4-fresh-qualification.json) |
| [P5](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/6) | Mandatory signed policy attestations and admission; early feasibility in P0, full slice after P1/P4 | S6/S7/S8/S14: real allow plus unsigned/wrong-digest/modified/unauthorized/expired/stale-policy/revoked denial; privilege denial; unavailable scanner/old DB fails closed | Merged at aee6cd2; [signed admission evidence](results/p5-admission-qualification.json) |
| [P6](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/7) | Mandatory versioned technical mappings/export; source review in P0, depends on evidence contracts | S10: 4–6 applicable CIS checks, ≥4 NIST mappings, 2–3 verified PCI 4.0.1 mappings; reproducible hashes, scope, manual/unknown/stale results and JSON + readable export | Merged and verified at 1bff974; [S10 ledger](p6-ledger.md) |
| [P7](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/8) | Demo, recovery, evaluation and polish; depends on all prior gates | S1–S14 with negative controls, reproducible fresh-clone run, baseline comparison/raw timings, resource measurements, CI, safe cleanup and supported-host qualification | Qualified on macOS ARM64; [fresh-clone evidence](results/p7-fresh-clone.json), [P7 ledger](p7-ledger.md) |

## Delivery history

P3 merged in PR #12 at `a16d4cb`. P4 passed its fresh Compose/build/push/clean-pull, scan, Kind lifecycle and direct attachment gates in [PR #13](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/13). P4 merged at f81309a. P5 signing and admission passed the technical acceptance gates on PR #14. P5 merged at aee6cd2. P6 merged in PR #15 at 1bff974 and passed merged-revision verification. The paired Job capture experiment merged in PR #16 at 11cca3b. P7 merged the [scale-to-zero experiment](p7-scale-design.md) in [PR #17](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/17).

Inventory scan reuse merged in [PR #18](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/18). The reproducible patched fixture merged in [PR #19](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/19). All fourteen scenarios and the scoped lab commands merged in [PR #20](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/20) at 6fc936a.

## Test matrix

- Unit/contract: validation, deterministic serialization/hash and reason codes, policy freshness/exception boundaries, migrations, replay idempotency, lifecycle state matrix and source-reviewed mapping metadata. No Docker or network.
- Fixture integration: raw Trivy parser schema drift, DB transaction/restart behavior, scanner provenance, mapping export escaping and evidence references. Mark synthetic data explicitly.
- Real local integration: Kind watch/410/reconciliation, Floci OCI and ECR APIs, independent Cosign verification, admission allow/deny and failure recovery.
- Evaluation: each S1–S14 scenario has setup, exact digests, independently expected truth, negative control, timing and artifacts. Compare periodic-only against watch/history on the same scenario inputs; report denominators, unknown coverage and false closures. No invented metrics.

Full scenarios, fields and definition of done remain in HANDOFF.md; this plan does not reduce them. Terraform is optional and must not delay ECR correctness. No real AWS account, production remediation, distributed services or large UI.

## GitHub delivery map

| Phase | Tracking issue | Suggested branch | PR state |
| --- | --- | --- | --- |
| P0 | [#1](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/1) | `phase/p0-compatibility` | [Merged #9](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/9); evidence and gaps in P0 ledger |
| P1 | [#2](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/2) | `phase/p1-ingestion` | [Merged #10](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/10) |
| P2 | [#3](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/3) | `phase/p2-inventory` | [Merged #11](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/11) |
| P3 | [#4](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/4) | `phase/p3-lifecycle` | [Merged #12](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/12) |
| P4 | [#5](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/5) | `phase/p4-floci-ecr` | [Merged #13](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/13) |
| P5 | [#6](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/6) | `phase/p5-attestation-policy` | [Merged #14](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/14) |
| P6 | [#7](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/7) | `phase/p6-compliance-evidence` | [Merged #15](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/15) |
| P7 | [#8](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues/8) | `phase/p7-evaluation` | [Merged scenario suite #20](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/pull/20) |

All P0–P7 implementation items are merged. The independent P7 fresh-clone run passed all fourteen scenario gates and scoped cleanup. The P7 ledger records the acceptance and merge revisions.

## P0 reproduction checklist (qualification completed)

1. Read HANDOFF.md, the workflow, dependencies and threat model; use issue #1 as the phase tracker.
2. Start a fresh `phase/p0-compatibility` branch from the final repository-readiness commit on `main`.
3. Write the bounded P0 design, independent smoke expectations and ledger; commit the expectation freeze before executable integration changes.
4. Open a linked draft PR for that implementation item when its real commit exists. Run only project-scoped, explicitly identified local resources; serialize heavy qualification.
5. Resolve/pin and prove the chosen toolchain; update the compatibility ledger and issue with actual evidence. Keep P0 open for any unmet gate.

Apache-2.0 was selected by the owner during P0. The owner retained the original source gate and supplied the publications; exact-source review and source-aligned runtime qualification passed. [P0 results](p0-ledger.md) retain all earlier failures and final evidence. P1 now proceeds from the observed merged P0 base; P1 merge was owner-authorized; P2 merge was owner-authorized; P3 was subsequently merged by the owner.
