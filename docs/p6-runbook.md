# Generate a technical evidence report

Run `make controls` from the checkout with the project Python environment installed. It writes `.local/p6/payments.json` and `.local/p6/payments.html`, regenerates each format against a second SQLite database and checks byte equality. Open the HTML file locally. Each control expands to show the procedure, source, applicability, reviewer, limitations and evidence references. The evidence appendix contains each referenced record, its provenance, observation time and hash.

For one export, use the report CLI directly.

```sh
.tools/venv/bin/python -m app compliance report \
  --db .local/p6/report.sqlite3 --bundle demos/p6/payments.json \
  --as-of 2026-11-28T03:26:00Z --format html > .local/payments.html
```

Use `--format json` for machine consumption. Exit 0 means the report was generated, including any technical failures. Exit 2 indicates invalid inputs. An operational error returns 1. The time argument selects the historical assessment cutoff. Individual evidence records retain their original timestamps. The [qualification ledger](p6-ledger.md) dates the generation of the checked-in samples.

## Interpreting the sample

The [dossier](../demos/p6/payments.json) combines three explicitly fictional records (Pod, coverage/exception inventory and reviewer decision) with two independently pinned projections of the [P5 public qualification](results/p5-admission-qualification.json). The latter records come from revision `3546ad1` and retain the observed namespace, digest, scan hash, signer fingerprint, policy and admission response hashes. The historical source file has SHA-256 `ed782711b163b94ac5dfa5eede5216aa1322cb3d641aaae4b9582defc06db4b9`. The fictional Pod was never submitted to Kind. The report credits only the specific historical admission requests. The PCI rows retain open questions about CDE scope, risk ranking, timing and assessor independence.

The scope review excludes only the selected SI-2 replacement procedure for this initial-release example. A subsequent real replacement or regression needs its own evidence. The [design](p6-design.md) lists all eleven mappings and the expected outcomes from the [publication review](framework-sources.md).

## Report on stored scan and lifecycle evidence

Select a scan ID from `csle --db PATH scans list`. For a replacement, select a P3 assessment ID and use its exact `state.inventory_scope`, `replacement_digest` and referenced replacement scan ID. Put the following fields in a JSON dossier: `schema_version` ("1"), `demo_label`, `asset_scope`, `image_digest`, `kubernetes_version`, `records` (an empty array for a native-only report) and the selected `scan_id` and/or `assessment_id`. Run the same report command against the database that holds those IDs.

The scan must have executed locally with a pinned Trivy binary. The reader resolves its original report and DB metadata, checks immutable image and scanner identity and emits a bounded receipt. The lifecycle reader checks the assessment hash, replays its frozen facts and verifies the exact inventory scope and replacement digest. For positive replacement evidence the selected scan must be one of the assessment's fixed-scan references. Scans may support multiple scoped reports. An image-only scan cannot establish workload membership. Unknown identities and relevant gaps withhold positive conclusions.

For a replay against the retained P3 qualification database, run `.tools/venv/bin/python tests/integration/p6_native.py`. It uses SQLite backup to work on a disposable copy. This optional replay needs the local P3 evidence identified in its [qualification record](results/p3-qualification.json). The public payment example and offline tests are self-contained.

## Scope and storage

This version assesses one selected image and one scope at a time. Its hardening checks support the reviewed Kubernetes 1.35.10 profile and the two qualified P5 hardening denials. A stored digest or hash establishes content identity. Trust in native receipts relies on the local CSLE database and toolchain pins. Inline scan records cannot claim a native execution, and arbitrary admission results cannot claim the pinned P5 provenance.

A bundle is bounded to 1 MiB and 1,000 inline records. Preserve the input bundle, exact cutoff, SQLite evidence for referenced native IDs, and the matching mapping revision to replay an export. Use a copy when the original database must remain read-only. First use migrates the reporting database and writes validated evidence to its append-only reporting table. Assessment rows, including technical passes, apply only to the named procedure. A report does not certify compliance.

Native reports replay the explicitly selected decision at the supplied cutoff. For a later assessment, select the corresponding later lifecycle ID. The reader does not search for a newer replacement, regression or policy change outside the supplied dossier.
