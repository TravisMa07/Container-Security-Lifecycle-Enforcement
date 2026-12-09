# P7 isolated lab and reset

Base bf96a7c. Fresh-clone setup uses the locked host tools, the checksum-verified chart, the locked node-build inputs and a locally built Docker config ID. A 12-lowercase-hex run ID determines a unique network, single-node Kind cluster, explicit context and private kubeconfig. Existing names or receipts fail closed. The operator opts into privileged local setup. Helm and Kubernetes calls use the exact kubeconfig/context. Cluster readiness and Kyverno deployment availability are live gates.

Expectations frozen before implementation:

- Reject path traversal, old lab names, alternate contexts, and ambiguous run IDs before effects.
- Before cleanup validate the labeled network ID, all endpoint IDs, names, and ownership. Reject a substituted ID, unexpected member or changed name before removing any container. Use immutable IDs for mutations. A second cleanup accepts an already removed owned resource.
- A run may include its Floci Compose container and registry sidecar. Before enrolling them verify run network, exact names, pinned image identity, project label on Floci and private data bind source on the sidecar. Keep private evidence, SQLite and data directories. Cleanup never switches current kube context or prunes shared Docker resources.
- Reset means verified cleanup followed by setup under a new run ID. Preserve the first receipt and private evidence. Verify both cycles serially on the supported host; offline identity tests qualify only guards.
