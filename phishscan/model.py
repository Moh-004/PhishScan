"""The data structures PhishScan works with."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Weights double as the points a finding adds to the risk score."""

    INFO = 0
    LOW = 2
    MEDIUM = 5
    HIGH = 9

    @property
    def label(self) -> str:
        return self.name.title()


@dataclass(frozen=True)
class Link:
    """A URL found in the email."""

    url: str
    host: str
    text: str = ""  # the clickable text, for HTML links (used to spot mismatches)


@dataclass(frozen=True)
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str


@dataclass
class Email:
    """A parsed email, with just the bits the checks care about."""

    from_addr: str = ""
    from_name: str = ""
    reply_to: str = ""
    return_path: str = ""
    to: str = ""
    subject: str = ""
    date: str = ""
    auth_results: str = ""
    received: list[str] = field(default_factory=list)
    text_body: str = ""
    html_body: str = ""
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)

    @property
    def from_domain(self) -> str:
        return self.from_addr.split("@")[-1] if "@" in self.from_addr else ""

    @property
    def reply_to_domain(self) -> str:
        return self.reply_to.split("@")[-1] if "@" in self.reply_to else ""

    @property
    def return_path_domain(self) -> str:
        return self.return_path.split("@")[-1] if "@" in self.return_path else ""


@dataclass(frozen=True)
class Finding:
    """One thing the analyser noticed."""

    check: str  # short id, e.g. "reply_to_mismatch"
    severity: Severity
    title: str
    detail: str


@dataclass
class Report:
    email: Email
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return sum(int(f.severity) for f in self.findings)

    @property
    def verdict(self) -> str:
        score = self.score
        if score >= 15:
            return "High risk"
        if score >= 6:
            return "Suspicious"
        if score >= 1:
            return "Low risk"
        return "Looks clean"
