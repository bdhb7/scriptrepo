# Security policy

## Reporting a vulnerability

Please report security problems **privately** to the contact listed in
`/.well-known/security.txt` of the affected installation (for the project itself, open a
private security advisory on the repository). Do not open a public issue.

Include, as far as you can:

- the affected version/commit and component (web UI, API, raw endpoint, deployment files);
- steps to reproduce or a proof of concept;
- the impact you expect (data exposure, account takeover, code execution on clients…).

We aim to acknowledge reports within **3 working days**, give a first assessment within
**10 working days**, and release a fix for confirmed high/critical issues within **30 days**.
We will credit you in the release notes unless you prefer otherwise.

Good-faith research that respects the rules below will not lead to legal action from us:

- test only against your own installation, never against someone else's data;
- no denial-of-service, spam, social engineering or physical attacks;
- do not access, modify or keep data that is not yours beyond what is needed to show the issue;
- give us reasonable time to fix before disclosure.

## Scope notes

ScriptRepo serves scripts meant to be piped into a shell (`curl | bash`, `irm | iex`).
Of particular interest:

- serving a script version that was not approved, or content other than the pinned version;
- reading private scripts without a valid session, share link or API token;
- the session cookie or CSRF token reaching the raw domain;
- bypassing 2FA, sudo mode (re-authentication), rate limits or the last-admin safeguards;
- secrets (tokens, OTPs, passwords) appearing in logs, emails or the audit log;
- tampering with the append-only audit log or immutable script versions.

## Supported versions

Only the latest release receives security fixes. Upgrade instructions are in the README.

## Hardening reference

See `docs/ASVS-L2.md` for the OWASP ASVS Level 2 checklist and the README section
"Bảo mật vận hành" for deployment recommendations.
