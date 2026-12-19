# Security Audit

**v3.4.0-beta.1** · [MIT license](LICENSE) · [Release notes](RELEASE.md)

Security Audit helps website owners and developers turn permission rules and review evidence into a report they can check. It separates who can perform an action, who can see more information, what changes, whether the change persists and who was wrongly refused access.

For example, a staff member might see a note in a permitted view and also have a forbidden print option. The extra operation matters even when the person learns nothing new.

## Choose how to start

- **Ask your AI agent for a review.** Install the skill below and supply a redacted policy and observations. Your agent's privacy, connectivity and billing settings apply.
- **Check a structured report locally.** Use the Node.js tools independently. They need no package installation, model account or API key. The tools check the records you provide. They cannot establish that the evidence is true.

This beta supports defensive review, web control checklists, remediation tracking and report comparisons. It cannot monitor a live website, inspect a deployment automatically or guarantee security. Keep source material, credentials and private reports out of this folder.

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

Start with [offline operations](OPERATIONS.md) and [base records](V3.md). Follow [reporting 3.4](V34.md) for new assessments. The [3.1](V31.md), [3.2](V32.md) and [3.3](V33.md) guides document earlier formats. Preserve old snapshots and reassess the evidence before migration.

Keep records in a separate private directory. Windows file validation requires a fixed local drive and Windows PowerShell with Add-Type available. Run the documented preflight first. If it fails, resolve the environment issue before relying on results. Review all exports for sensitive content.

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
