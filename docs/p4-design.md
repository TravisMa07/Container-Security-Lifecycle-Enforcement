# P4 Floci image inventory

Base is the merged P3 tree. Issue #5 and HANDOFF sections 8, P4 and S9 govern delivery.

The first item adds a targeted read-only registry sync for one named ECR repository and immutable digest. The caller supplies separate explicit loopback Floci API and backing registry endpoints. Use local emulator credentials, a fixed account and region, and the qualified backing path 000000000000/us-east-1/<repository>. Verify the scoped repository and image detail through ECR and verify manifest/config bytes through the existing OCI resolver. Record observed tags, endpoints, observation time, index/selected manifest, config, platform and emulated_aws_ecr provenance in an append-only SQLite receipt. Registry sync never produces scan evidence or an admission decision.

## Frozen expectations

- A remote endpoint, tag in place of digest, or malformed repository must fail before connecting.
- Missing, ambiguous or conflicting repository/account/digest responses cannot produce a receipt. Never follow a returned repository URI to a new host.
- An invalid OCI byte digest or platform must fail the sync. For an index retain both requested and selected digests.
- Persist successful observations atomically. Two observations of a moved tag retain their separate times and identities. Replaying identical receipt bytes is idempotent. Listing after restart verifies stored identity.
- Real first-item acceptance requires an existing pinned local Floci profile, its ECR metadata and its actual backing registry bytes. Later P4 qualification joins executed Trivy and Kind runtime evidence, exercises clean pulls and documents direct attachment behavior. Keep issue #5 open until every phase gate passes.
