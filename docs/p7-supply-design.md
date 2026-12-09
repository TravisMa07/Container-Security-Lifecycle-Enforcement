# P7 registry, release and admission evaluation

Base bf96a7c. Use one run-owned Kind network, Floci/Distribution profile and explicit, endpoint-checked kubeconfig. Reserve loopback port 15120 for the checked-in release policy. Keep the locked original, reconstructed patched and CI release fixture digests distinct. Use the real pinned Trivy binary and actual database, independent local Cosign trust and the enforcing Kyverno policy. Fail qualification if the benign input acquires a prohibited condition.

| Scenario | Independent acceptance |
| --- | --- |
| S9 | Push the locked patched build through the Floci ECR URI. Pull and hash manifest, config and layers into an empty OCI layout. Compare registry receipt, scanner and observed running Pod to the locked manifest. An absent digest fails sync. Floci reports unsupported native scan APIs. |
| S12 | Independently count severities from the raw scanner result for the CI release fixture, match stored finding count and digest, and observe a permitted hardened Pod. Report the actual findings even if the count is nonzero. Missing scanner evidence requires review. |
| S14 | With a complete local copy of application sources, the real policy and previously populated database, leave the scanner uninstalled. Expect SCAN_UNAVAILABLE. With a one-second database age limit, expect DB_STALE. The unchanged policy and current scanner must independently permit the digest. |
| S6 | Probe an unsigned repository, the wrong subject reference and an expired approval. Require the expected signature, reference and expiry diagnostics respectively. |
| S7 | Accept a hardened Pod with the current signed approval, observe the created Pod UID and matching runtime digest, then deactivate the assessment and deny a new request. |
| S8 | Deny a privileged Pod during server dry-run. Admit the same hardened Pod and signed image as the paired control. |

Freeze seven scored admissions: valid and hardened-control allow; unsigned, wrong-subject, expired, revoked and privileged deny. Require a matching reason on each denial and an admission success on each allow. Score exactly one additional API request after each policy has propagated, retaining all convergence attempts separately with timestamps. Report class supports and both error counts. Unrecognized request failures do not count as policy denials. The matrix measures stabilized policy decisions only. Keep raw command results and artifact bytes private. Retain only selected hashes, counts, UTC observations and case timings for review.
