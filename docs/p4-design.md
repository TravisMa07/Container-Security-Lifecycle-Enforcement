# P4 Floci image inventory

Base is the merged P3 tree. Issue #5 and HANDOFF sections 8, P4 and S9 govern delivery.

The first item adds a targeted read-only registry sync for one named ECR repository and immutable digest. The caller supplies separate explicit loopback Floci API and backing registry endpoints. Use local emulator credentials, a fixed account and region, and the qualified backing path 000000000000/us-east-1/<repository>. Verify the scoped repository and image detail through ECR and verify manifest/config bytes through the existing OCI resolver. Record observed tags, endpoints, observation time, index/selected manifest, config, platform and emulated_aws_ecr provenance in an append-only SQLite receipt. Registry sync never produces scan evidence or an admission decision.

## Frozen expectations

- A remote endpoint, tag in place of digest, or malformed repository must fail before connecting.
- Missing, ambiguous or conflicting repository/account/digest responses cannot produce a receipt. Never follow a returned repository URI to a new host.
- An invalid OCI byte digest or platform must fail the sync. For an index retain both requested and selected digests.
- Persist successful observations atomically. Two observations of a moved tag retain their separate times and identities. Replaying identical receipt bytes is idempotent. Listing after restart verifies stored identity.
- Real first-item acceptance requires an existing pinned local Floci profile, its ECR metadata and its actual backing registry bytes. Later P4 qualification joins executed Trivy and Kind runtime evidence, exercises clean pulls and documents direct attachment behavior. Keep issue #5 open until every phase gate passes.

## Run locally

Start the qualified local profile following the [P0 runbook](p0-runbook.md). The following commands expect the existing demo repository and verified ARM64 fixture in the cis profile. The API and backing registry have separate host ports.

```sh
csle registry sync --provider floci-ecr --api-url http://127.0.0.1:14586 \
  --registry-url http://127.0.0.1:15120 --repository csle-p0/demo \
  --digest sha256:1829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29
csle registry list
.tools/venv/bin/python tests/integration/p4_real.py --kind
```

The integration command creates a private clean OCI layout and SQLite database under .local/p4. With --kind it creates and retains a small Deployment in a new project namespace. The node uses the backing registry on its Docker-network IP and port 5000 via the [P3 profile setup](p3-runbook.md). The test checks the successful kubelet pull event for the exact requested reference and Pod UID, plus a running container with the verified manifest digest. Containerd may report a different previously cached repository alias for identical bytes. Both references are preserved.

## Fresh-profile closure expectations

Start a uniquely named Compose project on the existing qualified Kind network. Pin both service images from the lock. Inspect that both published ports bind only to IPv4 loopback. Reject collisions before provisioning. Create a new repository, rebuild the vetted P3 fixture without layer cache and push its bytes. Require matching published tag, ECR detail, independently pulled manifest/config/layers, executed Trivy scan, and new Kind Deployment with a successful digest-qualified pull. Evaluate the observed finding/exposure. Record local gate results, including denial if the image fails the feasibility policy.

Exercise direct Cosign attachment using a new local test key, a P4 evidence-only predicate scoped to the actual scan, and immutable subject. Independent verification retrieves from the registry and checks signed subject and predicate. Wrong-key verification must fail. This transport probe cannot issue product approval. Keep the new resources and keys in the isolated local lab. Product policy signing and admission remain P5.

## Reproduce the full gate

On the supported macOS ARM64 Docker Desktop host, run `make bootstrap` and provision the Kubernetes 1.35.10 cis profile following the [P0 runbook](p0-runbook.md). For a new checkout set `CSLE_P0_PROFILE=csle-p0-cis`, `CSLE_P0_API_PORT=14586` and `CSLE_P0_REGISTRY_PORT=15120` for P0 provisioning. The fresh test accepts its dedicated kubeconfig at .local/p0/kubeconfig or the retained source-clone path. Keep the context kind-csle-p0-cis. Docker Compose must be installed on the same local Unix Docker endpoint.

```sh
make p4-qualify P4_PRIVILEGE_FLAG=--allow-privileged-local
```

The flag grants the test Floci access to the local Docker socket. Each run selects two unused loopback ports, creates a unique Compose project and private registry data directory, and retains its small Kind Deployment, per-address node registry configuration and evidence. The command prints the private run directory. Its result.json contains the receipt, scan, assessment and signer identifiers. It uses the locked base and two checksum-verified APKs, rebuilding with the package-install network disabled. Initial dependency downloads may require network access. Published registry traffic uses lab-only HTTP. The signer uses disposable local keys and the P4 inventory predicate. P5 owns issuance of a deployment authorization.

## Provider interfaces

The implemented Floci form of `RegistryInventoryProvider` is the collector function `sync_image(api_url, registry_url, repository, digest, platform)`. A successful call returns an observation time, provider/account/repository, observed tag aliases and a verified OCI resolution. A failed lookup or digest mismatch produces an error before persistence. The plain OCI resolver `resolve(image_ref, endpoint, platform)` can verify manifest, config and platform independently of ECR. Its result has no ECR metadata.

A future optional `InspectorFindingProvider` would accept an explicitly selected account, region, repository and immutable digest and return provider-attributed findings, collection time and evidence identifiers, with coverage/error status. It must preserve its source independently of the Trivy execution record. Any future fixture implementation must identify its output as `synthetic_contract_test`. This phase implements only the Floci inventory and plain OCI paths.
