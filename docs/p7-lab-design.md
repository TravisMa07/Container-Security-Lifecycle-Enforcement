# P7 isolated lab and reset

Base bf96a7c. Fresh-clone setup uses the locked host tools, the checksum-verified chart, the locked node-build inputs and a locally built Docker config ID. A 12-lowercase-hex run ID determines a unique network, single-node Kind cluster, explicit context and private kubeconfig. Existing names or receipts fail closed. The operator opts into privileged local setup. Helm and Kubernetes calls use the exact kubeconfig/context. Cluster readiness and Kyverno deployment availability are live gates.

Expectations frozen before implementation:

- Reject path traversal, old lab names, alternate contexts, and ambiguous run IDs before effects.
- Before cleanup validate the labeled network ID, all endpoint IDs, names, and ownership. Reject a substituted ID, unexpected member or changed name before removing any container. Use immutable IDs for mutations. A second cleanup accepts an already removed owned resource.
- A run may include its Floci Compose container and registry sidecar. Before enrolling them verify run network, exact names, pinned image identity, project label on Floci and private data bind source on the sidecar. Keep private evidence, SQLite and data directories. Cleanup never switches current kube context or prunes shared Docker resources.
- Reset means verified cleanup followed by setup under a new run ID. Preserve the first receipt and private evidence. Verify both cycles serially on the supported host; offline identity tests qualify only guards.

## Run on the supported host

Use a clean checkout on macOS ARM64, Docker Desktop with the local `desktop-linux` Unix socket, kubectl, uv, network access for locked artifacts, and sufficient Docker memory for Kubernetes, Kyverno and the scenario workloads. Run `make bootstrap` to install the pinned Kind, Helm, chart and Python environment. Run these commands from the checkout root. The default setup builds a uniquely tagged node from the hash-verified release archive and locked base image. The launcher verifies the resulting node version and the availability of all four Kyverno deployments.

```sh
run_id=$(openssl rand -hex 6)
.tools/venv/bin/python scripts/p7_lab.py up --run-id "$run_id" --allow-privileged-local
```

The receipt is `.local/p7/labs/$run_id/lab.json`. Use the explicit context and kubeconfig in that receipt when running scenarios. The local service profile for the supply scenario is `csle-p4-$run_id` on the receipt's network. Scenario evidence and partial-setup command logs stay in the checkout's ignored `.local` directory.

```sh
next_id=$(openssl rand -hex 6)
.tools/venv/bin/python scripts/p7_lab.py reset --run-id "$run_id" --new-run-id "$next_id" --allow-privileged-local
.tools/venv/bin/python scripts/p7_lab.py down --run-id "$next_id"
```

For a repeat using an existing verified node build, pass `--node-record /absolute/path/to/node-image.json` to setup. The referenced image must still exist. Its config ID, architecture, version, archive hash and base reference must match. Cleanup verifies all owned container and network identities, removes the run-specific tag, and records the result in the same private receipt. When startup fails after creating the ownership receipt, use the same `down` command and inspect the preserved logs for the failed step.
