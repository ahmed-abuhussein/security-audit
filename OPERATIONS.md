# Offline operations

Follow [the v3 record contract](V3.md) for all required evidence, owners, dates, approvals, privacy checks and policy defaults.

Run Node from this trusted skill directory. RUN means a private parent-owned directory outside the repository on a local disk. Use absolute paths. Each --out writes a new file exclusively. Use new snapshot names, validate them and retain the last good copy. No tool needs a network or installs packages.

## Preflight and checkpoints

~~~sh
node audit.cjs preflight RUN
node audit.cjs web-template --out RUN/web-review.json
node audit.cjs validate RUN
node audit.cjs checkpoint RUN --out CHECKPOINT.json
node audit.cjs restore CHECKPOINT.json NEW_DIRECTORY
node audit.cjs resume NEW_DIRECTORY CURRENT_REF
~~~

Use preflight before assigning work. It tests the schema loader, scratch creation and both bounded readers. Windows needs a fixed local drive, PowerShell with Add-Type and regular files with no junctions or hard links. The reader prefers PowerShell 7 in the standard system-drive Program Files folder and otherwise uses Windows PowerShell. Other systems need no-follow and nonblocking open. Use trusted parent paths. Do not bypass failures. Record filesystem limitations separately from target sandbox capability. OS isolation, clean environment, resource limits, agent availability, toolchain and budget require independent checks. Use source-only guidance if isolation is unavailable.

## Documents

- run-metadata.json follows run-metadata-schema.json. Use string identifiers, absolute target, source_ref as immutable commit or snapshot identifier with an explicit dirty marker if needed, scope full, paths or diff, scope_paths array, optional base_ref required for diff, web boolean, budget integer or null, spent integer, companions and prior_runs arrays, shared_file_owner string and execution_policy as defined in SKILL.md. Use a new run_id. For CI use exact repository owner/name and clean head SHA. Record incomplete_reason whenever incomplete.
- threat-model.json follows threat-model-schema.json. Keep the same repo and source_ref.
- Initialize findings.json, coverage-ledger.json and remediation.json as empty arrays before planning. Use web-template only for web services. Complete all web rows as described in WEB-PROTECTION.md. Register every confirmed issue in remediation.json. An in-progress snapshot may have pending ledger fingerprints without final records.
- Cross-file validation checks schema, budget, scope, owner register, revision, model and fingerprint links. Completed runs need reviewed work, no unfinished units and dispositions for all candidates. The checks cannot authenticate evidence or prove reviewer independence.
- For a diff, record both revisions, excluded paths and the actual limits. In the report distinguish a new change, pre-existing behavior and uncertain attribution. Never infer introduction from first appearance in a report.

Checkpoints contain structured files only. Keep architecture, notes, evidence and prose alongside the original run. Restore into a fresh private directory only. Resume prints the units and fingerprints needing review. Reconcile the last known spend, unfinished assignments, original artifacts and write owners. Update run_id, resume_from and status before continuing. Replan on changed or dirty source and re-check relevant current files even on a matching ref. Revalidate all carried records. Do not reset a budget or assume missing evidence. Large snapshots exceeding combined 5 MiB, 1,000 items per array or depth limits use separate validated files in a new snapshot directory instead.

## Reporting

~~~sh
node audit.cjs summary RUN --out RUN/SUMMARY.md
node audit.cjs compare PREVIOUS RUN OLDER --out RUN/changes.json
node audit.cjs sarif RUN --out RUN/findings.sarif
node audit.cjs gate RUN policy.json
~~~

OLDER is optional and may repeat. Compare uses confirmed fingerprints. Recurring means seen in supplied earlier history or previously verified fixed. Unchanged compares root cause and severity. Only a dated independently verified closure at the current revision can mark an absent finding resolved. Keep prior unresolved items in the register until closed. Note different scopes and missing history. For older v1 or v2 reports preserve originals and compare manually until new fields have been reconstructed from evidence. Never fabricate missing facts.

The summary shows policy status, controls and reminders. Add context and owner actions to REPORT.md. SARIF includes generic descriptions, classifications, locations and hashed identifiers. Review titles and paths for secrets before any sharing. Policy returns 0 for pass, 1 for processing failure and 2 for blocked. Use an owner-controlled policy file outside untrusted input. Never take a pass to mean the application has no vulnerabilities.
