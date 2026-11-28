"""Lightweight secret scanner (gitleaks-style rules) for script content.

Findings carry the rule name and line number only, never the matched text, so they are
safe to store, log and show to anyone who can see the script's metadata.
"""

import re
from dataclasses import dataclass

MAX_FINDINGS = 50

# Values that are obviously placeholders, not secrets.
_PLACEHOLDER = re.compile(
    r"^(?:\$|%|\{|<|\[)|changeme|change_me|example|placeholder|your[_-]|xxx|\*\*\*|redacted"
    r"|dummy|sample|secret_here|password_here|todo",
    re.I,
)


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: re.Pattern[str]
    # Index of the capture group holding the secret value to check against placeholders.
    value_group: int | None = None


RULES: tuple[Rule, ...] = (
    Rule("private_key", re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    Rule("aws_access_key_id", re.compile(
        r"(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}(?![A-Z0-9])")),
    Rule("aws_secret_access_key", re.compile(
        r"(?i)aws.{0,20}(?:secret|private).{0,20}[=:]\s*['\"]?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"),
        value_group=1),
    Rule("github_token", re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})")),
    Rule("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    Rule("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    Rule("slack_webhook", re.compile(
        r"hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{16,}")),
    Rule("teams_webhook", re.compile(
        r"https://[a-z0-9-]+\.webhook\.office\.com/webhookb2/[A-Za-z0-9@/-]{40,}")),
    Rule("telegram_bot_token", re.compile(r"\b\d{8,10}:AA[0-9A-Za-z_-]{33}\b")),
    Rule("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    Rule("stripe_live_key", re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}")),
    Rule("azure_storage_key", re.compile(r"AccountKey=[A-Za-z0-9+/]{86}==")),
    Rule("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    Rule("scriptrepo_token", re.compile(r"\bsr_[A-Za-z0-9_-]{20,}")),
    Rule("url_credentials", re.compile(
        r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@'\"]{1,64}:([^\s@/'\"]{3,128})@[^\s/'\"]+"),
        value_group=1),
    Rule("powershell_plaintext_securestring", re.compile(
        r"(?i)ConvertTo-SecureString\s+(?:-String\s+)?['\"]([^'\"]{6,})['\"]\s+-AsPlainText"),
        value_group=1),
    Rule("hardcoded_password", re.compile(
        r"(?i)(?<![a-z])(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token"
        r"|auth[_-]?token)[a-z0-9_]*['\"]?\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"),
        value_group=1),
)


def scan(text: str) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    seen: set[tuple[str, int]] = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        if len(line) > 4096:
            line = line[:4096]
        for rule in RULES:
            for match in rule.pattern.finditer(line):
                if rule.value_group is not None and _PLACEHOLDER.search(
                    match.group(rule.value_group)
                ):
                    continue
                key = (rule.name, lineno)
                if key not in seen:
                    seen.add(key)
                    findings.append({"rule": rule.name, "line": lineno})
                    if len(findings) >= MAX_FINDINGS:
                        return findings
                break
    return findings
