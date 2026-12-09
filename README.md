# Container Security Lifecycle & Enforcement

CSLE is a planned local-first container vulnerability lifecycle and deployment enforcement tool. It will correlate immutable image identities with Kubernetes workload history, verify scoped remediation and regression, and export bounded technical evidence.

**Current status: P0 merged; P1 is merged with scan ingestion/SQLite CLI; P2 lifecycle collection is merged. P3 scoped correlation/remediation is merged; P4 Floci/ECR is merged and verified on ARM64; P5 signed release policy and admission merged in PR #14; P6 technical evidence reporting merged in PR #15; P7 evaluation is in progress; the MVP is incomplete.** [HANDOFF.md](HANDOFF.md) is the authoritative specification. Signed security attestations, functional Floci/ECR integration, and PCI DSS 4.0.1 evidence mappings are mandatory MVP gates.

The implementation stays small: one Python CLI/application, one watcher process, SQLite, and external Kind, Trivy, Kyverno, Cosign and Floci services. No distributed pipeline, large UI or real AWS account is required.

The repository is public. [Implementation issues](https://github.com/TravisMa07/Container-Security-Lifecycle-Enforcement/issues) track P0–P7. Each implementation item will use a linked PR when work begins; future-phase PRs are not created in advance. See [contributing](CONTRIBUTING.md).

## Start here

- [Architecture and decisions](docs/architecture.md)
- [Phased implementation and acceptance plan](docs/roadmap.md)
- [Development workflow](docs/sdlc.md)
- [Dependency research and host observations](docs/dependencies.md)
- [Threat model](docs/threat-model.md)
- [Qualification ledger](docs/implementation-ledger.md)
- [Limitations](docs/limitations.md)

Run `make bootstrap` for project-local pinned P0 tools, `make test` for offline safety tests, `make check` for document integrity, and `make doctor` for read-only prerequisite discovery. See the [P0 runbook](docs/p0-runbook.md) and [P0 results](docs/p0-ledger.md). P0 source review, contracts, negative cases and a clean-clone Kubernetes1.35.10 qualification passed. [Final evidence](docs/results/p0-final-qualification.json) records the source revision and tested scope; PR#9 is merged. The P1 CLI supports digest-bound scan imports and the pinned local demo scan (96 offline tests and real integration passed); see the [P1 runbook](docs/p1-runbook.md). P2 adds namespaced history/snapshot/gap commands (144 tests and real Kind scenarios passed) and is merged; see the [P2 runbook](docs/p2-runbook.md). P3 adds scoped lifecycle assessment (180 tests and real replacement/regression acceptance passed) on the qualified P3 revision; see the [P3 runbook](docs/p3-runbook.md). P5 product policy is merged. P6 adds a scoped compliance evidence export. P7 owns the full-demo evaluation.

Development host observed: macOS 26.5.1 ARM64, Docker Desktop 4.92.0 / Engine 29.8.0, 15 Docker CPUs and about 7.75 GiB Docker memory. Linux and AMD64 support remain unqualified.

Licensed under [Apache-2.0](LICENSE), selected by the owner during P0. External tools, datasets and images retain their own licenses and usage terms.

Reproduce the Floci registry build, scan, workload correlation and direct Cosign attachment with the [P4 commands](docs/p4-design.md). The [qualification ledger](docs/p4-ledger.md) records the supported environment and test results.

The [P5 runbook](docs/p5-runbook.md) covers signed assessments, namespace admission, revocation and recovery. The [qualification ledger](docs/p5-ledger.md) records local, CI and real-cluster results.


Run `make controls` to generate the fictional payment workload's JSON and HTML reports in `.local/p6/`. The report covers four CIS, four NIST and three PCI DSS technical procedures. It includes a host PID failure, missing host IPC enforcement evidence and the organizational facts an assessor must review. See the [report guide](docs/p6-runbook.md) and [qualification ledger](docs/p6-ledger.md).

The first [P7 experiment](docs/p7-ledger.md) measured Job capture on Kind. Across one deliberately timed 60-second polling interval, watch history captured all three TTL-deleted Jobs and periodic lists captured zero. Both methods captured the retained control. Run `make p7-capture` against the qualified lab, or replay the [published receipt](docs/results/p7-job-capture.json) offline with `.tools/venv/bin/python scripts/p7_metrics.py docs/results/p7-job-capture.json`.

The [scale-to-zero experiment](docs/p7-scale-design.md) followed one digest-bound finding through two live checkpoints. Periodic inventory and watch history both showed the image running, then configured with zero running Pods. The finding stayed open at both checkpoints. [Recorded measurements](docs/results/p7-scale-metrics.json)
