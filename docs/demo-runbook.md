# Run the fourteen-scenario CSLE demo

Use a clean checkout on macOS ARM64 with Docker Desktop running on its local Unix socket, Compose, kubectl, uv, and network access to the locked release archives, images, APKs and current Trivy database. The supported profile runs one Kubernetes 1.35.10 Kind node, Kyverno, Floci and its OCI registry. Keep loopback port 15120 available. The checked-in release policy uses this exact local authority. Setup requires local authorization for Kind's privileged node and Floci's Docker socket. All SDK requests use local test credentials.

```sh
make doctor
make bootstrap
run_id=$(openssl rand -hex 6)
make demo RUN_ID="$run_id" P7_PRIVILEGE_FLAG=--allow-privileged-local
```

Keep the run ID printed at startup. The command creates a dedicated Docker network and a private kubeconfig, waits for all four Kyverno deployments, then runs one suite at a time. An existing ready lab with that ID can be used for its first demo. An optional `NODE_RECORD=/absolute/path/to/node-image.json` selects a previously verified local node build. The default builds the pinned release. The fixture builder also accepts a previously cached pair of release APKs at `.local/p3/packages/` and verifies their hashes against the checked-in recipe.

| Scenario | What to inspect in the summary |
| --- | --- |
| S1 | Which short-lived Jobs each observer captured, the retained control, delay per Job, API attempts, process CPU, peak resident memory and database growth. |
| S2 | Compare the live Deployment and its scaled-zero state. The affected digest remains configured and remediation stays open. |
| S3, S4 | Compare a retained old reference, complete replacement and later reintroduction. Inspect matched scan IDs, the verification link and false closures. |
| S5 | Observe recovery of the retained Job after observer restart and the unreconstructable Job within the recorded coverage gap. |
| S6–S8 | Compare unsigned, wrong-subject, expired, revoked and privileged submissions with hardened signed admissions. The live Pod must run the signed digest. |
| S9 | Compare the Floci ECR receipt, fresh clean OCI pull, Trivy evidence and running digest. The native scan API negative control reports the emulator's actual response. |
| S10 | Compare payment dossier JSON and HTML exported through two fresh SQLite stores with the checked-in exports. Counts include manual review and insufficient evidence. |
| S11 | Compare two report imports and replayed workload event counts. A later reusable scan request measures scanner executions avoided. |
| S12 | Read the actual scan severities for the CI release fixture and its real admission decision. |
| S13 | Read the two tag destinations in order. Compare their independent scan records and the signer result after the tag moves. |
| S14 | Compare actual decisions for an absent scanner, a strict DB-age control, and the current scan under the release policy. |

The summary is `.local/p7/labs/$run_id/demo/summary.json`. It records the tested revision, immutable image inputs, suite timings, scenario metrics and hashes of the private receipts. The same directory contains `payments.html`, `payments.json`, per-suite stdout/stderr and `artifacts.json` with the private receipt locations. Only the summary and the fictional payment exports are intended for sharing. The checkout's ignored evidence includes private keys, tokens and raw workload records. For exact inputs and per-scenario oracles, see the [capture](p7-design.md), [scale](p7-scale-design.md), [lifecycle](p7-lifecycle-design.md) and [supply](p7-supply-design.md) designs.

An admission count covers additional server dry-runs after policy propagation. Exposure scores cover the deliberately selected checkpoints. Phase timings include setup, real CLI and API calls, convergence and evidence retention. An unavailable dependency or changed vulnerability intelligence can stop the run. Read the failing suite's stderr and receipt before starting a new lab.

## Stop or reset

```sh
make down RUN_ID="$run_id"
```

Cleanup checks ownership and immutable IDs, removes the run's containers, network and node tag, and retains command logs, registry data, SQLite evidence and exports. To replace a lab with a new isolated one, choose an unused ID and run the demo there.

```sh
next_id=$(openssl rand -hex 6)
make reset-demo RUN_ID="$run_id" NEW_RUN_ID="$next_id" P7_PRIVILEGE_FLAG=--allow-privileged-local
make demo RUN_ID="$next_id" P7_PRIVILEGE_FLAG=--allow-privileged-local
make down RUN_ID="$next_id"
```

## Replay a published run

From a bootstrapped checkout, run:

```sh
.tools/venv/bin/python scripts/p7_verify_demo.py docs/results/p7-demo.json
```

The verifier checks all fourteen scenario entries against the locked fixture identities, expected outcomes, supports and timings. The live run collects Kubernetes observations, scans images and verifies signatures. The public summary retains hashes of the private receipts. [Qualification ledger](p7-ledger.md)
