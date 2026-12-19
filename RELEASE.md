# Security Audit v3.4.0-beta.2

This prerelease is for evaluating defensive policy reviews and structured security reports. The package contains the agent skill, offline validators, schemas, web control checklist, illustrative records and automated tests.

## What changed since Beta 1

- Fixed Windows file-reader timeouts on GitHub-hosted runners. The reader prefers a standard system installation of PowerShell 7 and uses Windows PowerShell when that installation is absent. File safety checks and the 12-second limit remain in place.
- Expanded the README with practical examples for password recovery, API keys, server input, direct IP access and permissions.
- Kept the 3.4 report format, existing test suite and both MIT notices. No new features were added.

## Before using the beta

Follow the [quick start](README.md) and keep previous snapshots. New assessments use quality version 3.4. Existing 3.1 through 3.3 snapshots remain readable. Back up older skill installations before replacing them.

Review scope decisions before relying on a release hold. A reviewer can flag a hypothetical input outside the stated policy. Equivalent users may need to be grouped manually. Record disputed-only candidates separately when comparing otherwise clean reports. Synthetic test results cannot establish performance on production systems.

For sensitive reports follow [SECURITY.md](SECURITY.md). This release is distributed under the [MIT license](LICENSE).
