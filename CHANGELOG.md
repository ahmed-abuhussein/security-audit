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
