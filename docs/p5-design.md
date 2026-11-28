# P5 release policy

The first item in issue #6 is a local release gate for the two vetted ARM64 fixtures. It executes a fresh pinned Trivy scan against an exact repository@manifest, persists the executed evidence and returns a decision. A separate authorized issuer and independent verifier will consume the versioned policy and existing v1 security-predicate contract in subsequent P5 work. Evaluation has no key access.

## Frozen expectations

- The strict JSON policy has schema_version "1", policy_id, policy_version, allowed_registries (exact local authorities), scanner_version, scan_max_age_seconds, db_max_age_seconds, blocked_severities and exceptions. Each exception names one immutable digest, finding ID, policy version, owner, distinct approver, justification and UTC expiry. Unknown fields, duplicate keys and ambiguous exceptions fail validation. The canonical policy hash includes the exception contents.
- The default blocks HIGH and CRITICAL. UNKNOWN requires review. A current exact exception may waive only its specific blocked finding. Expiry is exclusive. An exception cannot waive uncertain identity, missing coverage or stale evidence.
- Only an independently executed scan may support allow. Trusted executable, version, report/DB identity, selected subject and platform, nonempty package coverage and freshness must be verified. Age exactly at the maximum is stale. A future scan/DB cannot pass. The gate takes no imported file, scan ID or caller-provided clock.
- Bad registry returns deny before scanning. Missing evidence, scanner failure or a stale DB returns review_required. Both yield nonzero exit status. A current supported scan within policy returns allow and exit zero. Each response includes the policy hash, subject, decision, reason codes, applicable evidence IDs and applied exception IDs. Denied and review cases never unlock signing.
- Exercise allow and blocked severity through the CLI against the actual patched and original fixtures. Record observed outcomes for the current DB. Test strict boundaries, exception scoping, imported/invalid evidence and scanner failure separately. Keys, issuance and admission remain separate P5 acceptance gates.
