# Security Audit v3.4.0-beta.1

This prerelease is for evaluating defensive policy reviews and structured security reports. The public package contains the agent skill, offline validators, schemas, web control checklist, illustrative records and automated tests.

## What changed

- Separate affected operations, policy violations and role groups in summaries.
- Require evidence of an entitlement and a refusal before counting wrongful denial.
- Distinguish disputed decisions, missing answers and explicit uncertainty.
- Compare role-level changes across rounds and check evidence labels against review records.

## Before using the beta

Follow the [quick start](README.md) and keep previous snapshots. New assessments use quality version 3.4. Existing 3.1 through 3.3 snapshots remain readable. Back up older skill installations before replacing them.

Review scope decisions before relying on a release hold. A reviewer can flag a hypothetical input outside the stated policy. Equivalent users may need to be grouped manually. Record disputed-only candidates separately when comparing otherwise clean reports. Synthetic test results cannot establish performance on production systems.

For sensitive reports follow [SECURITY.md](SECURITY.md). This release is distributed under the [MIT license](LICENSE).
