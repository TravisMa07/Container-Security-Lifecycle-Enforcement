# Container Security Lifecycle & Enforcement

CSLE connects a Trivy finding on an immutable container image to the Kubernetes workloads that run or reference it. A Deployment scaled to zero still references its image. A verified replacement can regress if that digest reappears in scope. Each verdict retains the observations, scan and coverage gaps that explain it.

The P0–P7 MVP is qualified on macOS ARM64 with Docker Desktop. Two real lab runs passed all fourteen acceptance scenarios. [Fresh-clone results](docs/results/p7-fresh-clone.json) · [Scope and limitations](docs/limitations.md)

## How it works

```mermaid
flowchart LR
    R[Floci ECR and OCI registry] --> T[Digest resolution and Trivy]
    K[Kind list and watch] --> S[(SQLite evidence)]
    T --> S
    S --> L[Scoped lifecycle assessment]
    S --> E[CIS, NIST and PCI evidence export]
    T --> P[Fresh release policy evaluation]
    P --> C[Cosign signed approval]
    C --> A[Kyverno admission in Kind]
```

The Python CLI, collector and assessment engine share one SQLite evidence model. Admission uses independently configured signer trust and verifies the subject, policy, active assessment and freshness. The local registry emulates ECR inventory. Trivy supplies vulnerability evidence. [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md)

## Try the evidence report

On the supported macOS ARM64 host, install the prerequisites listed in the dependency guide, then run from the checkout:

```sh
make bootstrap
make check
make test
make controls
open .local/p6/payments.html
```

The fictional payments report covers four CIS checks, four NIST mappings and three PCI DSS 4.0.1 technical procedures. Expand a control to inspect its evidence, provenance and limits. The JSON and HTML exports reproduce at a fixed historical cutoff. [Report guide](docs/p6-runbook.md) · [Sample HTML](docs/results/p6-payments.html) · [Sample JSON](docs/results/p6-payments.json)

![Technical evidence report for the fictional payments workload](docs/results/p6-payments.png)

## Run the full demo

On Docker Desktop for macOS ARM64, the following commands create a dedicated Kind cluster, start Floci, run the scenario suite and remove that run’s containers and network. Each run retains its local receipts under the printed directory. Use an unused run ID. The emulator requires access to the local Docker socket. [Demo runbook](docs/demo-runbook.md)

```sh
run_id=$(openssl rand -hex 6)
make demo RUN_ID="$run_id" P7_PRIVILEGE_FLAG=--allow-privileged-local
make down RUN_ID="$run_id"
```

## Observed results

| Controlled scenario | Result |
| --- | --- |
| Three short-lived Jobs completed and disappeared between two scheduled lists | Watch history captured 3/3. Periodic inventory captured 0/3. Both methods captured the retained control. |
| A Deployment scaled from one running Pod to zero | Both methods classified both checkpoints correctly. The affected finding stayed open at both. |
| Old digest replaced, then reintroduced in a second namespace | Four of four remediation decisions matched independent observations. Regression linked to the earlier verification. |
| Stabilized Kyverno admission requests | Both expected allows and all five expected denials matched. The allowed Pod ran the signed digest. |
| Two inventory scans requested within a 300-second reuse interval | One real execution and one verified cache hit for the same immutable digest, scanner and database. |

Replay all fourteen recorded scenarios with `.tools/venv/bin/python scripts/p7_verify_demo.py docs/results/p7-demo.json`. These denominators describe the recorded local fixtures. A workload created and deleted during a watch outage can leave unknown history. Linux and AMD64 host provisioning remain unqualified. The supported setup uses macOS ARM64, Docker Desktop, a single Kind node, loopback registry endpoints and local development keys. [P7 evaluation ledger](docs/p7-ledger.md) · [Dependencies](docs/dependencies.md) · [Limitations](docs/limitations.md)

The [roadmap](docs/roadmap.md) tracks implementation and merge status. The [handoff](HANDOFF.md) defines the acceptance gates. See the [development workflow](docs/sdlc.md), [contribution guide](CONTRIBUTING.md) and [Apache-2.0 license](LICENSE).
