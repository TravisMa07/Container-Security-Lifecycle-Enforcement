# P4 first inventory item

Base a16d4cb (merged PR #12). Expectations frozen at 6697ad6. Parent owned CLI, migration 5, locks and serialized Kind qualification. Separate contributors owned the collector, receipt storage and initial integration harness. The parent extended the harness to deploy a new workload.

On macOS ARM64 with the retained csle-p0-cis profile, clean implementation 37be161 passed 177 unit tests and 17 contract tests with `make test`, plus `make check` and compileall. A new Python 3.12.16 environment installed the 12 hash-locked application packages offline. Running `.tools/venv/bin/python tests/integration/p4_real.py --kind` produced the [source-attributed result](results/p4-inventory.json). The receipt survived CLI restart. The scan produced 11 findings for the selected digest. The running Pod matched that digest after an observed successful pull. Raw data remains private under .local/p4.

| Floci 2.5.0 operation | Status | Observed evidence |
| --- | --- | --- |
| DescribeRepositories | works | Returned scoped account, ARN, URI and name for the pinned demo. |
| DescribeImages by digest | workaround | Digest and repository identity matched. Filtered responses omitted the p0 alias that ListImages supplied. |
| ListImages | works | Bounded pagination supplies observed tag aliases and confirms the digest. An incomplete or conflicting list rejects the sync. |
| StartImageScan and DescribeImageScanFindings | unsupported | Both returned UnsupportedOperation in the real test. Trivy performed the scan. |
| OCI manifests and blobs | works | Fresh OCI layout verified size/hash for config and layer plus immutable manifest identity. |

Initial CLI red rejected the registry command. Collector reds exposed acceptance of conflicting image/repository identities and the omitted tag. Storage reds exposed missing content identity and history; later tests cover rollback, replay and tamper rejection. Initial real Kind check expected identical repository strings in the desired image and runtime ID. The retained preliminary run showed a successful fresh pull from the backing registry and a different containerd alias for identical bytes. The corrected check binds the exact pull event to the same Pod and independently validates its running manifest digest. All three run namespaces and the restarted project Floci/registry containers were retained.

This item uses the previously pushed fixture, a fresh OCI directory, the existing Docker image store and one ARM64 Kind node. Remaining P4 work includes reproducible Compose startup and fresh build/push qualification alongside a direct attachment check for the integrated path. Product policy evaluation and issuance remain P5 work. No real AWS identity or scanner behavior was exercised. Issue #5 stays open.

The initial clean run at 5b6161a also passed. A subsequent malformed-wire regression reproduced SDK coercion of an invalid repositories collection. Commit 37be161 validates raw ECR collection types before SDK decoding. The full offline suite and real Kind run were repeated at that clean revision.

## Fresh-profile acceptance

Freeze de32d50 and clean implementation `63b78ab2c6d81efc7e1d29496b55b8d1aaaf7c80`. Scoped contributors owned Compose startup, the direct attachment probe and runtime collection. The parent integrated the build and acceptance command, validated private registry storage and executed the suites serially on the Kind node. Local environment was macOS 26.5.1 ARM64, Docker Engine 29.8.0 with containerd image store, Compose 5.5.1 and Kubernetes 1.35.10.

| Gate | Result on the executed revision |
| --- | --- |
| Compose startup and storage | Verified locked Floci 2.5.0 and Distribution 3.1.2 image identities, both host bindings on 127.0.0.1, project network membership and the private registry data mount. |
| CreateRepository and DescribeRepositories | Both worked. Listing before creation was empty. Listing and targeted describe after creation returned the same account, repository and path-style URI. ListImages initially returned zero images. |
| Build, push and independent clean pull | A no-cache rebuild reproduced 06fc10cd… from the P3 recipe. Docker pushed through the Floci API endpoint. A new OCI layout retrieved the manifest, config and all three layers through the backing registry and verified their hashes. Base/APK caches were available on this host. |
| DescribeImages and ListImages | The immutable ECR digest and observed fixed tag matched the receipt. Registry sync survived a CLI restart. |
| Scan and runtime | Trivy scanned that digest. The kubelet pulled the exact node-visible reference. The P2 observer collected the running Pod with zero errors and P3 assessed one finding as running/open. The P0 local severity/freshness gate passed. |
| StartImageScan and DescribeImageScanFindings | Both returned UnsupportedOperation for the actual image. |
| Direct Cosign attachment | Cosign 3.1.4 published to and verified from the same backing repository. Verification required the expected signed subject and predicate, including scan and receipt IDs. Wrong-key verification failed at the signature threshold; the trusted key verified again. |
| Offline regression and review | All 204 tests passed (187 unit and 17 contract) in the development environment and a fresh hash-locked environment. Documentation and compilation checks passed. The earlier retained-profile integration also passed on this revision. Independent review rehashed all five OCI objects and checked receipt/scan/assessment IDs against the private database. |

[Fresh run evidence](results/p4-fresh-qualification.json) records the source, environment-specific endpoints, exact digests, signer identity and lifecycle assessment. Run `make p4-qualify P4_PRIVILEGE_FLAG=--allow-privileged-local` to reproduce. The private logs, database, raw scans, OCI store and keys stay under .local/p4. Prior first-item evidence remains available above.

The first provisioning probe detected inherited catalog entries. Docker inspection showed a shared default named volume despite the distinct sidecar name. Setting both persistent-path and host-persistent-path selected a per-run bind mount. Startup now checks the actual Docker mount and empty inventory. The next isolated provisioning/build probe and the final full run passed. The earlier probe stopped before image push. The failed and successful project profiles were retained. The pinned implementation describes the two storage modes in [Floci's registry manager](https://github.com/floci-io/floci/blob/2.5.0/src/main/java/io/floci/aws/services/ecr/registry/EcrRegistryManager.java).

The qualification covers the fixed ARM64 fixture, a new registry and an existing project Kind node. AMD64, a cold Docker daemon, production TLS and AWS IAM/Inspector fidelity remain unqualified. Terraform is optional and was omitted. Local transport-key verification is separate from P5 policy issuance and Kyverno enforcement. All P4 technical acceptance gates passed on the branch. Owner acceptance, merge and merged-revision verification remain separate.
