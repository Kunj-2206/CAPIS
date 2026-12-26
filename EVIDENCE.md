# CAPIS evidence and approval changes

## Verify an existing run offline

From the project root, in the existing development environment, run
`python -m capis.output.check_run "PATH_TO_RUN_DIRECTORY"`.
Pass the folder that contains `events.jsonl`, `graph.json`, and `raw/manifest.jsonl`.
The checker reads local files. It does not invoke tools, contact providers, execute Cypher, or change the evidence.

The JSON summary gives record counts and capture sequence numbers. Exit code 0 means the checker found no recorded gaps. Code 1 indicates gaps or a non-completion outcome. Code 2 indicates invalid input. These codes describe the record, not the security of a system.

- The audit chain check verifies internal consistency. It cannot prove authenticity without a separately trusted digest.
- Older Windows manifests counted bytes before newline conversion. The checker accepts both lengths for legacy records. New captures record a SHA-256 digest of the stored bytes.
- Syntax checks cover JSON, JSON Lines and XML. A syntactically valid document may contain no observations. A zero graph delta alone cannot distinguish a duplicate from an unsupported field.
- Direct service evidence requires a finding attached to the exact service. The separate network endpoint estimate groups an alias only when run records consistently resolve it to one address present in the graph. Virtual host records remain distinct.
- The phase outcome remains available for compatibility. Read `quality.status` for evidence quality. The graph coverage fraction includes host records and service records, so it differs from direct service linkage.
- A queue item has an explicit review disposition. A reviewer may call `set_disposition(key, state)` in memory. Reviewed items remain pending until completed, rejected, invalidated or expired. Historical entries cannot be backfilled automatically.
- New audit logs record execution and ingestion separately. The old flat-file ledger remains a legacy reader. Graph deltas are never copied into it as finding counts.

## Behavior changes

Operator refusal applies to the same tool on a verified address or name for the life of that gateway, including changes of port or arguments. No new approval is inferred from alias grouping. Invalid model decisions, parser errors and turn limits stop with distinct outcomes. The example uses a simulated executor and synthetic scope. Reports go into separate run folders.

The live runner refuses a configured USD ceiling because the existing provider adapters cannot guarantee a dollar limit. This includes the supplied capped configurations. Enforceable metering is still required for those configurations. No live requests are needed for the offline checker.

The ignore rules protect new untracked files only. Revoke exposed credentials separately. Existing tracked secrets and prior history require repository-owner cleanup.

## Verification

Run `python -m pytest -q` in the development environment. Tests use synthetic records, local fixtures and mocked execution. The patch includes no uploaded engagement artifacts.
