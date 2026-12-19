# Contributing

The v3.4.0-beta.3 release is frozen. New work belongs in a separate revision. For a security concern use [private reporting](SECURITY.md).

For ordinary bugs describe the version, platform, expected result and observed result using fictional records. Keep contributions under the [MIT license](LICENSE). Submit only material you have the right to contribute.

## Local checks

Run these commands from the repository root with Node.js 22 or 26.

~~~sh
node audit.cjs benchmark role-benchmark.json
node --test --test-concurrency=1 audit.test.cjs validate-coverage-ledger.test.cjs validate-findings.test.cjs
~~~

Platform-specific filesystem tests skip on the other operating system. Include regression coverage for behavior changes, retain compatibility with prior records and explain any migration. Keep the CLI dependency-free. Review the diff for private content before sharing.

Use a fresh release extraction for adapter checks. The adapter copies the entire folder. Keep generated wrappers and private report artifacts outside the repository.
