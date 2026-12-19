# 3.4.0-beta.3

- Fixed the calendar command, which its own privacy check always blocked.
- Rewrote the sensitive-value check. It recognizes more key formats, escaped JSON keys and partly encoded text, stays fast on long input, and no longer blocks names such as risk-assessment-for-login or ordinary token handling in a proposed patch.
- Everyone named on a ledger check now counts as a worker and cannot approve the result.
- Added execution.method (source or local). Under 3.4 only an approved local result is labelled demonstrated. Migration: add method to each confirmed finding in existing 3.4 runs. Runs at 3.1 through 3.3 keep their labels.
- Added init, example and ledger-ids, with a schema for coverage-ledger.json.
- Restored REMEDIATION.md and WEB-PROTECTION.md. Replaced the minimum agent count, which relied on undefined roles, with the number of people recorded.

# 3.4.0-beta.2

- Fixed Windows file-reader timeouts on GitHub-hosted runners. The reader prefers a standard system installation of PowerShell 7 and uses Windows PowerShell when that installation is absent. File safety checks and the 12-second limit remain in place.
- Expanded the README with practical examples for password recovery, API keys, server input, direct IP access and permissions.
- Kept the 3.4 report format, existing test suite and both MIT notices. No new features were added.

# 3.4.0-beta.1

- Separate operation, rule and role totals with distinct disputed and excluded decisions.
- Require entitlement evidence and check evidence labels against records.
- Track omitted dimensions, explicit uncertainty, disputed decisions and per-role differences across rounds.
- Verify the extracted package and derive the optional local plugin version from VERSION.

# 3.3.0-beta.1

- Distinguishes restricted fields on permitted views from newly granted operations.
- Requires evidence that an entitled recovery attempt was blocked before recording wrongful denial from consumption.
- Compares role and operation pairs across rounds and reports mismatches, omissions and extras separately.

For current assessments follow [reporting 3.4](V34.md).
