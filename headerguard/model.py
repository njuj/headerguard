from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from functools import cached_property

from . import page as html

PASS, WARN, FAIL, INFO = "pass", "warn", "fail", "info"
# control characters, bidi controls that can reorder a line on screen, and characters that print as nothing: by
# Unicode category (Cc, Cf with zero-width and tag characters, Zl, Zp, lone surrogates Cs), not a list
_CANDIDATE = re.compile("[^\x20-\x7e]")         # printable ASCII is never unsafe: only the rest is looked up
UNPRINTABLE = frozenset(("Cc", "Cf", "Zl", "Zp", "Cs", "Cn"))   # Cn: unassigned in this Python's Unicode


def _escape(m: re.Match) -> str:
    c = m[0]
    if unicodedata.category(c) not in UNPRINTABLE:
        return c
    n = ord(c)
    return f"\\x{n:02x}" if n < 0x100 else f"\\u{n:04x}" if n < 0x10000 else f"\\U{n:08x}"


def clean(text) -> str:
    """`text` from a server or a page, printable on one line: control and bidi characters escaped."""
    return _CANDIDATE.sub(_escape, str(text))


@dataclass
class Snapshot:
    """Everything the checks need from one fetch. Pure data, so checks are trivially testable."""

    requested: str
    url: str
    status: int
    headers: list[tuple[str, str]]
    redirects: list[str] = field(default_factory=list)
    tls: dict | None = None
    body: str = ""          # the HTML, when the response is a page (first 2 MB)

    @property
    def https(self) -> bool:
        return self.url.lower().startswith("https://")

    def get(self, name: str) -> str | None:
        name = name.lower()
        return next((v for k, v in self.headers if k.lower() == name), None)

    def get_all(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]

    @cached_property
    def page(self) -> html.Page | None:
        return html.read(self.body, self.url) if self.body else None


@dataclass
class Check:
    id: str
    title: str
    status: str
    detail: str
    penalty: int = 0
