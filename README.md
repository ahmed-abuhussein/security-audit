# Security Audit

**v3.4.0-beta.3** · [MIT license](LICENSE) · [Release notes](RELEASE.md)

Security Audit helps website owners and developers answer three questions. Who was allowed to do something? What did the application actually allow? What evidence shows the problem was fixed?

Give the skill a written rule and a redacted observation, such as a test result, a code excerpt or a hosting setting. It compares them, describes the consequence for each affected group and suggests what to fix first. It also tells you what remains uncertain.

## What it helps you review

| Your question | What the review looks for |
|---|---|
| Could someone misuse a forgotten-password link? | Whether opening a link uses up a code, whether confirmation is limited to the intended account and whether used or expired codes stop working. |
| Could a customer see another customer's records? | Whether the server checks account ownership and permissions when someone views, changes, prints or exports a record. |
| Are our private API keys visible to visitors? | Evidence that private keys stay out of browser code, URLs, logs and error messages, and that the server limits what each caller may do. |
| Can a form send unintended instructions to the server? | Whether the server checks submitted fields and keeps user-entered data separate from database queries and system commands. |
| Can someone reach our server directly by IP address? | If traffic must go through a gateway, whether the supplied firewall and hosting rules restrict direct connections to the underlying server. Missing settings leave this question open. |

## What a result looks like

Suppose a staff member may read a note but only its author may print it. A recorded check shows that a staff member who did not write the note received permission to print it.

- **Who is affected?** Staff who can already read another person's note.
- **What changed?** They gained a print option. The check shows no additional information was revealed. It does not show that a copy was printed or saved.
- **What should we fix?** Enforce the author-only rule on the server when it receives a print request.
- **How do we know it's fixed?** Record one check showing the author can still print and another showing other staff can read the note but cannot print it.

A report distinguishes extra actions, information exposure, changes to stored data, changes that survive a session and legitimate requests that were wrongly refused. It separates supported findings from disputed claims and missing evidence. The offline tools can check report consistency, track unresolved fixes and compare reviews across versions.

## What to share

Use fictional names and redact passwords, reset links, API keys, personal records and private hostnames. You can start with a request like this.

> Our support staff can read customer invoices, but only managers may export them. A test account for support received export permission. What can we conclude, what is still unknown, and how should we check the fix?

The skill works when you ask for a review. It does not monitor traffic, block attacks, connect to your live server or change your settings. A passing report check cannot guarantee that your website is secure.

## Choose how to start

- **Ask your AI agent for a review.** Install the skill below and supply a redacted policy and observations. Your agent's privacy, connectivity and billing settings apply.
- **Check a structured report locally.** Use the Node.js tools independently. They need no package installation, model account or API key. The tools check the records you provide. They cannot establish that the evidence is true.

## Try the offline example

Extract the release ZIP into a new folder. Open a terminal in the folder containing `audit.cjs`. Use Node.js 22 or 26.

~~~sh
node audit.cjs benchmark role-benchmark.json
~~~

In the before result, look for `recall` of 1 and `role_scores.exact_fraction` of 0.5. Both fictional reviews identified the printing issue. One assigned its effects to the wrong people. In the after result these ratios are null because there were no expected issues.

## Install the skill

1. Use a clean extraction. Back up any existing `security-audit` folder before replacing it.
2. Copy the folder containing [SKILL.md](SKILL.md) and its supporting files to your agent's skills directory under the name `security-audit`. For agents using the shared skills directory, the path is `~/.agents/skills/security-audit` or `%USERPROFILE%\.agents\skills\security-audit` on Windows.
3. Restart the agent and try this fictional request.

> Use security-audit to review this source observation. Only editors may publish. A viewer received permission to publish. No publication was attempted. Explain what the evidence shows and what remains unknown.

Expect a distinction between being granted an operation and evidence that a publication occurred. To uninstall, remove only the copy you installed and restore your backup if needed.

### Optional local Claude Code adapter

From a clean release extraction, run `node adapter.cjs ../local-review`. This creates a new sibling directory containing a local plugin copy. It copies the whole extracted folder, so keep private files elsewhere. A Git checkout is unsuitable for this command. The adapter uses the version in [VERSION](VERSION). This independent project is unaffiliated with Anthropic or OpenAI.

## Work with real records

Run `node audit.cjs example NEW_DIRECTORY` to see a small fictional run. Start with [offline operations](OPERATIONS.md) and [base records](V3.md). Follow [reporting 3.4](V34.md) for new assessments. The [3.1](V31.md), [3.2](V32.md) and [3.3](V33.md) guides document earlier formats. Preserve old snapshots and reassess the evidence before migration.

Keep records in a separate private directory. Windows file validation requires a fixed local drive and PowerShell with Add-Type available. Run the documented preflight first. If it fails, resolve the environment issue before relying on results. Review all exports for sensitive content.

## Acknowledgment and licensing

This project builds on [Cloudflare’s Security Audit Skill](https://github.com/cloudflare/security-audit-skill/tree/20cefc6fe0b31f8070fb4edc0ec41a7c47bc51f4/skills/security-audit). Cloudflare released the original work under the [MIT License](LICENSES/Cloudflare-MIT.txt). This independently maintained version adds role-based reporting, evidence checks and tools for comparing reviews.

**Copyright (c) 2025-2026 Cloudflare, Inc.**

The [project MIT license](LICENSE) covers our contributions. Please retain both license notices when redistributing this project or substantial portions of it.

<details>
<summary>Cloudflare’s original MIT license</summary>

~~~text
MIT License

Copyright (c) 2025-2026 Cloudflare, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
~~~

</details>

## Project policies

See [security reporting](SECURITY.md), [contributing](CONTRIBUTING.md) and [changes](CHANGELOG.md). Distributed under the [MIT License](LICENSE).
