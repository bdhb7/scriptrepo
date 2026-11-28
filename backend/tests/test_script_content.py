import hashlib

import pytest

from app.security.secret_scan import scan
from app.services.script_content import (
    MAX_BYTES,
    ContentError,
    fold,
    normalize,
    normalize_tags,
    slugify,
)


@pytest.mark.parametrize("language", ["bash", "sh", "python"])
def test_unix_languages_use_lf(language):
    n = normalize("a\r\nb\rc\n", language, False)
    assert n.text == "a\nb\nc\n" and b"\r" not in n.data


@pytest.mark.parametrize("language", ["powershell", "batch"])
def test_windows_languages_use_crlf(language):
    n = normalize("a\nb\r\nc\rd", language, False)
    assert n.text == "a\r\nb\r\nc\r\nd"
    assert n.data == b"a\r\nb\r\nc\r\nd"


def test_other_keeps_line_endings():
    assert normalize("a\r\nb\nc", "other", False).text == "a\r\nb\nc"


def test_bom_only_for_powershell_and_counted_in_hash():
    n = normalize("﻿Write-Host 'hi'\n", "powershell", True)
    assert n.text == "Write-Host 'hi'\r\n"  # stored without BOM
    assert n.data.startswith(b"\xef\xbb\xbf")
    assert n.sha256 == hashlib.sha256(n.data).hexdigest() and n.size == len(n.data)
    assert normalize("﻿Write-Host 'hi'\n", "powershell", False).data[:3] != b"\xef\xbb\xbf"
    with pytest.raises(ContentError, match="bom_not_allowed"):
        normalize("echo hi", "bash", True)


def test_sha256_is_over_utf8_bytes():
    n = normalize("echo 'xin chào'\n", "bash", False)
    assert n.sha256 == hashlib.sha256("echo 'xin chào'\n".encode()).hexdigest()


@pytest.mark.parametrize("bad", ["echo \x00", "\x1b[31m", "a\x7f"])
def test_rejects_binary_control_characters(bad):
    with pytest.raises(ContentError, match="content_binary"):
        normalize(bad, "bash", False)


def test_rejects_empty_and_oversized():
    with pytest.raises(ContentError, match="content_empty"):
        normalize(" \n\t\n", "bash", False)
    with pytest.raises(ContentError, match="content_too_large"):
        normalize("a" * (MAX_BYTES + 1), "bash", False)
    # The limit counts bytes after CRLF expansion.
    with pytest.raises(ContentError, match="content_too_large"):
        normalize("a\n" * (MAX_BYTES // 2 - 10), "powershell", False)


def test_fold_and_slugify_vietnamese():
    assert fold("Sao lưu Đĩa D") == "sao luu dia d"
    assert slugify("Sao lưu Đĩa D: hằng ngày!") == "sao-luu-dia-d-hang-ngay"
    assert slugify("!!!") == "script"
    assert len(slugify("x" * 300)) == 100


def test_normalize_tags():
    assert normalize_tags([" Windows ", "windows", "Bảo mật", "", "a b"]) == [
        "windows", "bao-mat", "a-b"]


# --- secret scanner ----------------------------------------------------------------

POSITIVES = {
    "aws_access_key_id": "export AWS_ACCESS_KEY_ID=AKIA" + "IOSFODNN7EXAMPLQ",
    "aws_secret_access_key":
        'aws_secret_access_key = "wJalrXUtnFEMI/' + 'K7MDENG/bPxRfiCYzQWERTYUKQ"',
    "github_token": "TOKEN=ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "slack_token": "curl -H 'Authorization: Bearer xoxb-1234567890-abcdefghij'",
    "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----",
    "telegram_bot_token": "BOT=123456789:AA" + "b" * 33,
    "url_credentials": "psql postgresql://admin:S3cr3tPass@db.internal/prod",
    "powershell_plaintext_securestring":
        '$p = ConvertTo-SecureString "P@ssw0rd123" -AsPlainText -Force',
    "hardcoded_password": 'DB_PASSWORD="hunter2hunter2"',
    "scriptrepo_token": "curl -H \"Authorization: Bearer sr_abcdefghijklmnopqrstuv\"",
}


@pytest.mark.parametrize(("rule", "line"), POSITIVES.items())
def test_scanner_detects(rule, line):
    findings = scan("#!/bin/sh\n" + line + "\n")
    assert {"rule": rule, "line": 2} in findings


@pytest.mark.parametrize("line", [
    'PASSWORD="$DB_PASSWORD"',
    "password=${PASSWORD}",
    '$cred = Get-Credential',
    'password = "changeme123"',
    "psql postgresql://admin:$PGPASS@db/prod",
    'api_key = "<your-api-key>"',
    "echo 'hello world'",
])
def test_scanner_ignores_placeholders(line):
    assert scan(line) == []


def test_findings_never_contain_the_secret():
    findings = scan('DB_PASSWORD="hunter2hunter2"')
    assert "hunter2" not in repr(findings)
