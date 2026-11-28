# P5 operator runbook

P5 protects one named project namespace and one approved image per rendered policy. Use the ARM64 P0 CIS Kind profile, the pinned toolchain, the loopback registry on port 15120, the P3 patched fixture and Kyverno 1.20.0 with verification caching disabled. The [P4 commands](p4-design.md) document the fixture and network setup.

## Issue and verify

Run `make demo-keys`. The command creates a fresh local key pair under .local/p5/keys and prints the paths to the private key, public trust profile and release policy. The admin profile pins the public-key fingerprint, canonical release-policy hash, approval lifetime and one active assessment UUID. Retain the private key and its sibling .csle-issued directory together. Each issuance attempt consumes the assessment ID, including a failed or interrupted publish. Use a new UUID for each reassessment.

Set the following variables to the paths printed by demo-keys and the intended qualified image. These commands require only the public trust material for verification.

```sh
IMAGE=127.0.0.1:15120/csle-p3/patched@sha256:06fc10cde2cc1bf9a4860b7cc68aa844a72cd0af4fec6ef9e7da10842e3375ed
POLICY=policy/release-policy.json
csle attest issue "$IMAGE" --policy "$POLICY" --trust "$TRUST" --local-dev-key "$PRIVATE_KEY"
csle attest verify "$IMAGE" --policy "$POLICY" --trust "$TRUST"
```

`make sign-demo` generates a new demonstration identity and issues an approval for that fixture in one invocation. Cosign publishes the v1 custom in-toto statement in the same local OCI repository as the immutable image. Report, DB and scan identities remain in SQLite. Verification retrieves the statement from the registry using the independently configured public key and checks the exact repository and manifest, active assessment, policy hash/version, decision and deadlines. Approval ends at the earliest of its own TTL, either evidence freshness deadline or an applied exception deadline.

For a deployment, give the watcher only its namespaced read/list/watch credentials. Keep the signing key and durable ID markers under the signing account. Give the policy administrator control of the release policy, exception approvals, trust profile and cluster apply credentials. The signer needs registry write access and fresh scan evidence. The administrator and verifier need only the public key. Use file ownership and read-only distribution for those boundaries. The single-user test lab simulates the roles with separate invocations. Local keys use the pinned offline Cosign path without a public transparency log. CI receives no key, token for signing, or cluster credentials.

## Protect and revoke

Provision the new namespace before enabling workload creation. Use its immutable Kubernetes name label. Set NODE_IMAGE to the same repository path and digest, using the registry address reachable by the node. Set NS to the exact csle-p5-* namespace and KUBECONFIG to the dedicated project kubeconfig. Generate and inspect the manifests before applying them with the policy-admin identity.

```sh
csle admission render "$IMAGE" --node-image "$NODE_IMAGE" --namespace "$NS" \
  --policy "$POLICY" --trust "$TRUST" > .local/p5/admission.json
kubectl --kubeconfig "$KUBECONFIG" --context kind-csle-p0-cis apply -f .local/p5/admission.json
```

The Kyverno ImageValidatingPolicy verifies signatures and current signed content. A native ValidatingAdmissionPolicy and binding enforce exact image references and independent Pod restrictions across regular, init and ephemeral containers. They reject privileged containers, host namespaces and hostPath volumes, escalation, unsafe capabilities and a root or unspecified nonroot policy. Wait for the Kyverno webhook to register and the native policy to type-check. Confirm a signed, hardened Pod passes server-side dry run and a privileged or unsigned probe is denied by the expected policy before granting workload creation.

For immediate revocation, the admin can replace the namespace's Kyverno validations with an unconditional denial. This is a deliberate suspension of new admissions. Run only for the intended namespace.

```sh
kubectl --kubeconfig "$KUBECONFIG" --context kind-csle-p0-cis patch imagevalidatingpolicy "${NS}-images" \
  --type=merge -p '{"spec":{"validations":[{"expression":"false","message":"Approval suspended by administrator"}]}}'
```

Rotate the active assessment UUID in the administrator's trust profile when revoking or reassessing. A local trust-file change takes effect in the independent verifier immediately; cluster enforcement changes when the admin updates the deployed policy. After a fresh successful issuance, render and apply the replacement manifests and recheck the canaries. Existing running Pods continue to run. The test observes the same UID and digest before and after revocation.

## Failures and recovery

A protected admission fails closed when the registry cannot supply evidence or the registered validating webhook cannot be reached. Keep the dedicated admin kubeconfig available outside workload credentials. Inspect the Kyverno admission Deployment, Service, EndpointSlices, webhook configuration and the specific image policy. Restore the verifier and registry endpoints; check the signer fingerprint, exact image path, policy hash, approval validity window and scan/DB freshness. If approval was consumed or expired, reassess with a new ID and redeploy the verified policy. Confirm the invalid canary still fails and the valid one succeeds. Preserve the namespace guard during recovery.

The tested outage used an isolated copy of the active fail-closed webhook route scoped to one namespace, redirected to an absent Service, then restored. The real shared Kyverno controller remained online. Do not infer system-wide outage or recovery behavior for other policies from this case. The cache setting is `--imageVerifyCacheEnabled=false` in the pinned Kyverno installation. The expiry test submits the previously admitted approval again after its actual deadline with the policy left in place.

## Reproduce acceptance

`make policy-test` creates a new namespace, isolated registry repositories, policies and disposable test keys in the existing project lab. It records command output and the result under .local/p5. It retains project resources. The GitHub workflow independently copies the vetted base manifest by digest to a runner-local registry and executes the same release evaluation with a checksum-verified x86-64 Trivy. A future DB update that blocks this fixture should make the CI job fail. The hosted job exercises scanning and policy, while the local Kind suite exercises signing and admission.
