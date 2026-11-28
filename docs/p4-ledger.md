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
