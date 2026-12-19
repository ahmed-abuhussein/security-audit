# Website protection review

Follow [the v3 record contract](V3.md) for all required evidence, owners, dates, approvals, privacy checks and policy defaults.

Use web-controls.json as the required inventory for public sites, applications with a browser, APIs, dashboards and their supporting services. Explain each decision in language the owner understands. Review the protections documented by the owner and deployment configuration. Do not probe a website, contact an IP, request a reset, send email, retrieve secrets or make live changes.

## The four questions to answer first

- **Can a stranger reset my password?** Anyone may be able to click “Forgot password.” That click should only request a message. It must never change the account. A link preview must be harmless. Require a valid short-lived code, explicit confirmation and an atomic single use. Record how old links, sessions, MFA and account recovery through support are handled.
- **Can someone steal my API key?** Anything shipped to a browser is visible. Distinguish a deliberately public identifier from a private credential. Private keys belong on the backend. A backend proxy still needs user permissions and cost limits. If an actual secret was exposed, tell the owner to revoke or rotate it, review usage and remove the exposure. Never print the secret.
- **Can someone give my server instructions through the page?** Treat every browser value as untrusted, including hidden fields, uploads and AI prompts. The server must decide what each person can do and keep user data separate from executable instructions. A disabled button provides no protection by itself.
- **Does knowing my IP let someone in?** Public services often have public addresses. Where a gateway is required, confirm that only the intended gateway can reach the origin. Where direct access is intentional, require equivalent protections there. Record which network policy enforces this for IPv4 and IPv6. Never infer access from an address or DNS alone.

## Evidence and reporting

Use one web-review.json row per control. Mark verified only with current evidence for the entire applicable requirement. Include repository-relative references or a dated owner-supplied configuration record in basis. Use gap for a known missing protection, unknown for incomplete evidence or a scoped exclusion, and not_applicable only with an explicit explanation. Set next to the owner action or maintenance recommendation. A gap is a control observation and has no automatic severity. A missing deployment fact stays unknown. Never represent the checklist as comprehensive proof.

Include a readable table in REPORT.md with the question, outcome, evidence and next action. Always explain the four questions above and report any areas excluded. Add project-specific risks to the threat model including integrations, payment flows, shared accounts and sensitive data handling as applicable. Refresh at changes in architecture and before major releases.

Reference guidance includes [OWASP password recovery](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html), [OWASP REST security](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html) and [an example of authenticated origin access](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/).
