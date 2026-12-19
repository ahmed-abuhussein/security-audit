# Fixes and independent review

Follow [the v3 record contract](V3.md) for all required evidence, owners, dates, approvals, privacy checks and policy defaults.

For each confirmed fingerprint assign an accountable team, status and updated date (YYYY-MM-DD). Use remediation-schema.json. Keep old reports immutable. In the next run carry open items even if their code was excluded. A missing result never closes a ticket. Use open, in_progress, pending_verification, verified_fixed or reopened. Never mark a current confirmed item fixed. For a fix verified on another revision, retain historical proof separately and recheck before declaring it fixed here.

When asked for a fix proposal, prepare a minimal change plus regression tests in a separate private draft. Do not change the target. For existing LF text files with a final newline the offline generator uses the following draft shape before adding author and the mandatory approval from V3.md:

~~~json
{"fingerprint":"record-id","source_ref":"reviewed-ref","files":[{"file":"src/example.txt","before":"old\n","after":"new\n"}]}
~~~

Use whole file contents without any credentials. The tool checks the record and revision labels but cannot verify the contents against the repository. Confirm the original bytes match the approved baseline. For binary, secret-bearing or unsupported files provide written remediation instead. Keep drafts private and exclude them from publication.

~~~sh
node audit.cjs patch RUN DRAFT.json --out proposed.patch
~~~

1. State the rule the fix enforces. Include tests for continued legitimate use and safe rejection. For password resets include passive link preview, expiration, single use, session handling and accessibility of recovery.
2. Have a fresh reviewer compare the proposed diff against the trusted original and review scope, side effects, compatibility, permissions and rollback. Record reviewer, revision, patch hash, decision and remaining risks. Require new review after material edits. No independent reviewer means pending.
3. This skill never runs project code. Ask the owner to check applicability and run regression tests in an isolated environment on disposable copies. Record the exact evidence they supply. Without isolation, report tests as unrun. A successful syntax check alone cannot close a finding.
4. Seek owner approval before application. This tool never applies, commits or publishes. After an approved change ships, require a fresh review of the actual revision. Record resolution, verifier distinct from owner, verified_ref, verified_on and evidence. Reopen if the issue returns.
