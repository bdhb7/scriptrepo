"""Pure helpers for script content: normalisation, hashing, slugs, search folding."""

import hashlib
import re
import unicodedata
from dataclasses import dataclass

MAX_BYTES = 1024 * 1024
BOM = "﻿"
CRLF_LANGUAGES = {"powershell", "batch"}
LF_LANGUAGES = {"bash", "sh", "python"}
EXTENSIONS = {
    "bash": ".sh", "sh": ".sh", "powershell": ".ps1", "python": ".py", "batch": ".cmd",
    "other": ".txt",
}

SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$")
# C0 controls other than tab/LF/CR, plus DEL. NUL in particular breaks shells and Postgres.
_FORBIDDEN = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class ContentError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Normalized:
    text: str  # stored: line endings applied, never contains a BOM
    data: bytes  # exactly what is served/downloaded
    sha256: str
    size: int


def line_ending(language: str) -> str | None:
    if language in CRLF_LANGUAGES:
        return "\r\n"
    if language in LF_LANGUAGES:
        return "\n"
    return None  # "other": keep what the author sent


def normalize(content: str, language: str, bom: bool) -> Normalized:
    """Apply the language's line endings and the optional BOM (PowerShell 5.1 only).

    bash/sh/python -> LF, powershell/batch -> CRLF, other -> unchanged.
    """
    if bom and language != "powershell":
        raise ContentError("bom_not_allowed")
    text = content.lstrip(BOM)
    if _FORBIDDEN.search(text):
        raise ContentError("content_binary")
    eol = line_ending(language)
    if eol is not None:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        if eol != "\n":
            text = text.replace("\n", eol)
    if not text.strip():
        raise ContentError("content_empty")
    data = text.encode("utf-8")
    if bom:
        data = BOM.encode("utf-8") + data
    if len(data) > MAX_BYTES:
        raise ContentError("content_too_large")
    return Normalized(text=text, data=data, sha256=hashlib.sha256(data).hexdigest(),
                      size=len(data))


def served_bytes(text: str, bom: bool) -> bytes:
    data = text.encode("utf-8")
    return BOM.encode("utf-8") + data if bom else data


def fold(value: str) -> str:
    """Lower-case and strip diacritics (Vietnamese included): "Sao lưu Đĩa" -> "sao luu dia"."""
    value = value.replace("đ", "d").replace("Đ", "D")
    decomposed = unicodedata.normalize("NFKD", value)
    return "".join(c for c in decomposed if not unicodedata.combining(c)).lower()


def slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", fold(name)).strip("-")
    return slug[:100].rstrip("-") or "script"


def normalize_tags(tags: list[str]) -> list[str]:
    out: list[str] = []
    for tag in tags:
        t = re.sub(r"[^a-z0-9._-]+", "-", fold(tag.strip())).strip("-")[:32]
        if t and t not in out:
            out.append(t)
    return out[:20]
