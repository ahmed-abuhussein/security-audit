# Security Audit v3.4.0-beta.3

This prerelease is for evaluating defensive policy reviews and structured security reports. The package contains the agent skill, offline validators, schemas, web control checklist, illustrative records and automated tests.

## What changed since Beta 2

- Fixed the `calendar` command, which its own privacy check always blocked.
- Improved the sensitive-value check. It recognizes more key formats and escaped text, stays fast on long input, and no longer blocks ordinary phrases or normal token handling in a proposed patch.
- Closed a gap in reviewer independence. Anyone named on a ledger check now counts as a worker and cannot approve the result.
- Findings now record whether a result was read from source or observed in a local run. Under 3.4 only an approved local run is labelled demonstrated.
- Added `init`, `example` and `ledger-ids` commands, with a schema for the coverage ledger. See [offline operations](OPERATIONS.md).
- Restored the [fix review](REMEDIATION.md) and [website protection](WEB-PROTECTION.md) guides, and removed a minimum agent count that relied on undefined roles.

## Upgrading existing 3.4 records

Add `method` to the `execution` object of each confirmed finding. Use `source` or `local`. Without it the finding is labelled independently reviewed, and a record that claims `demonstrated` is refused. Runs at 3.1 through 3.3 keep their labels.

## Before using the beta

Follow the [quick start](README.md) and keep previous snapshots. New assessments use quality version 3.4. Existing 3.1 through 3.3 snapshots remain readable. Back up older skill installations before replacing them.

Review scope decisions before relying on a release hold. A reviewer can flag a hypothetical input outside the stated policy. Equivalent users may need to be grouped manually. Record disputed-only candidates separately when comparing otherwise clean reports. The sensitive-value check is pattern based and incomplete, so review every export manually before sharing. Synthetic test results cannot establish performance on production systems.

For sensitive reports follow [SECURITY.md](SECURITY.md). This release is distributed under the [MIT license](LICENSE).
