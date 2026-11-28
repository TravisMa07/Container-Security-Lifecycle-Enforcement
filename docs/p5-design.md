# P5 release policy

The first item in issue #6 is a local release gate for the two vetted ARM64 fixtures. It executes a fresh pinned Trivy scan against an exact repository@manifest, persists the executed evidence and returns a decision. A separate authorized issuer and independent verifier will consume the versioned policy and existing v1 security-predicate contract in subsequent P5 work. Evaluation has no key access.

## Frozen expectations

- The strict JSON policy has schema_version "1", policy_id, policy_version, allowed_registries (exact local authorities), scanner_version, scan_max_age_seconds, db_max_age_seconds, blocked_severities and exceptions. Each exception names one immutable digest, finding ID, policy version, owner, distinct approver, justification and UTC expiry. Unknown fields, duplicate keys and ambiguous exceptions fail validation. The canonical policy hash includes the exception contents.
- The default blocks HIGH and CRITICAL. UNKNOWN requires review. A current exact exception may waive only its specific blocked finding. Expiry is exclusive. An exception cannot waive uncertain identity, missing coverage or stale evidence.
- Only an independently executed scan may support allow. Trusted executable, version, report/DB identity, selected subject and platform, nonempty package coverage and freshness must be verified. Age exactly at the maximum is stale. A future scan/DB cannot pass. The gate takes no imported file, scan ID or caller-provided clock.
- Bad registry returns deny before scanning. Missing evidence, scanner failure or a stale DB returns review_required. Both yield nonzero exit status. A current supported scan within policy returns allow and exit zero. Each response includes the policy hash, subject, decision, reason codes, applicable evidence IDs and applied exception IDs. Denied and review cases never unlock signing.
- Exercise allow and blocked severity through the CLI against the actual patched and original fixtures. Record observed outcomes for the current DB. Test strict boundaries, exception scoping, imported/invalid evidence and scanner failure separately. Keys, issuance and admission remain separate P5 acceptance gates.

## Run the local gate

From the project checkout with the qualified P4 registry and `make bootstrap` environment, evaluate the patched fixture:

```sh
.tools/venv/bin/csle policy evaluate image \
  127.0.0.1:15120/csle-p3/patched@sha256:06fc10cde2cc1bf9a4860b7cc68aa844a72cd0af4fec6ef9e7da10842e3375ed \
  --policy policy/release-policy.json
```

The JSON result carries the policy hash, decision time, immutable subject, reason codes and evidence IDs. Exit 0 means allow for this evaluation, 1 covers deny/review or an operational failure, and 2 indicates invalid input. Only the qualified local Alpine fixtures and the pinned scanner profile support an allow. The CLI accepts a caller-selected policy and records its hash. A future issuer must independently authorize the active policy, exceptions and signer identity. Owner and approver fields in a local JSON file are declarations, not authenticated approvals.

The integration command `.tools/venv/bin/python tests/integration/p5_release.py` uses the retained P4/P3 fixtures on port 15120, two real scans, and a reserved unreachable loopback endpoint. Its expected fixture outcomes depend on the vulnerability DB; a future severity change requires inspecting the evidence before changing the oracle.

## Issuance and admission acceptance freeze

The local administrator provisions an independent trust profile for one active policy hash/version, public key fingerprint, approval lifetime and active assessment. The signer executes a fresh release evaluation and requires allow. It signs only the evaluated immutable image, binding the actual scan, DB time, policy identity, evidence, signer and timestamp. Expiry is the earliest policy lifetime, scan/DB deadline or applied exception deadline. Verification uses an independently configured public key, the current policy and active assessment. The local private key is available only to the issuer. Clock and report inputs are never supplied by an image publisher.

Use the v1 security-predicate contract, a distinct product predicate type and real Cosign registry attachment. Isolate each qualification under a new registry repository and protected namespace. Valid signed hardened Pods must run at the expected digest. Unsigned, invalid signature, wrong signer/subject, stale policy/scan/DB, absent scan, expired or revoked approvals and unavailable registry/verifier must fail closed. Exercise container hardening independently. Verify non-eviction of the admitted Pod after revocation. Keep signing secrets out of CI; gate pull requests on executable policy checks.

The [runbook](p5-runbook.md) documents the implemented signer, independent verification, admin policy rendering and recovery. [Qualification](p5-ledger.md) records the executed closure cases.
