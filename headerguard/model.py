from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import cached_property

from . import page as html

PASS, WARN, FAIL, INFO = "pass", "warn", "fail", "info"
# control characters, bidi controls that can reorder a line on screen, and characters that print as nothing
UNPRINTABLE = re.compile("[\x00-\x1f\x7f-\x9f\xad\u061c\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2069\ufeff]")


def clean(text) -> str:
    """`text` from a server or a page, printable on one line: control and bidi characters escaped."""
    return UNPRINTABLE.sub(lambda m: f"\\x{ord(m[0]):02x}" if ord(m[0]) < 0x100 else f"\\u{ord(m[0]):04x}", str(text))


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
