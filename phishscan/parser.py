"""Turn a raw .eml file into an :class:`Email`.

Uses Python's standard ``email`` library. Nothing here executes or renders the
message; attachments are only read as bytes and hashed, never opened.
"""

from __future__ import annotations

import email
import email.policy
import hashlib
import re
from email.header import make_header
from email.message import Message
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser

from phishscan.model import Attachment, Email, Link

# Matches http(s) URLs in plain text. Deliberately simple and greedy-stopping
# at whitespace or common trailing punctuation.
URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)


def parse_file(path: str) -> Email:
    with open(path, "rb") as fh:
        msg = email.message_from_binary_file(fh, policy=email.policy.default)
    return parse_message(msg)


def parse_bytes(raw: bytes) -> Email:
    return parse_message(email.message_from_bytes(raw, policy=email.policy.default))


def parse_message(msg: Message) -> Email:
    from_name, from_addr = parseaddr(_header(msg, "From"))

    out = Email(
        from_addr=from_addr.lower(),
        from_name=from_name,
        reply_to=parseaddr(_header(msg, "Reply-To"))[1].lower(),
        return_path=parseaddr(_header(msg, "Return-Path"))[1].lower(),
        to="; ".join(addr for _, addr in getaddresses([_header(msg, "To")])),
        subject=_header(msg, "Subject"),
        date=_header(msg, "Date"),
        auth_results=_header(msg, "Authentication-Results"),
        received=[str(make_header(email.header.decode_header(r))) for r in msg.get_all("Received", [])],
    )

    _walk_parts(msg, out)
    out.links = _collect_links(out.text_body, out.html_body)
    return out


def _header(msg: Message, name: str) -> str:
    value = msg.get(name)
    return str(value).strip() if value else ""


def _walk_parts(msg: Message, out: Email) -> None:
    for part in msg.walk():
        if part.is_multipart():
            continue

        filename = part.get_filename()
        disposition = (part.get_content_disposition() or "").lower()
        content_type = part.get_content_type()

        if filename or disposition == "attachment":
            out.attachments.append(_build_attachment(part, filename, content_type))
            continue

        try:
            payload = part.get_content()
        except (LookupError, ValueError):
            payload = part.get_payload(decode=True) or b""
            payload = payload.decode("utf-8", "replace") if isinstance(payload, bytes) else ""

        if content_type == "text/plain":
            out.text_body += payload
        elif content_type == "text/html":
            out.html_body += payload


def _build_attachment(part: Message, filename: str | None, content_type: str) -> Attachment:
    raw = part.get_payload(decode=True) or b""
    return Attachment(
        filename=filename or "(unnamed)",
        content_type=content_type,
        size=len(raw),
        sha256=hashlib.sha256(raw).hexdigest(),
    )


class _LinkExtractor(HTMLParser):
    """Pulls href + visible text out of <a> tags without rendering anything."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data: str) -> None:
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._href:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def _collect_links(text_body: str, html_body: str) -> list[Link]:
    seen: set[tuple[str, str]] = set()
    links: list[Link] = []

    def add(url: str, anchor: str = "") -> None:
        url = url.strip()
        if not url.lower().startswith(("http://", "https://")):
            return
        host = _host_of(url)
        key = (url, anchor)
        if key in seen:
            return
        seen.add(key)
        links.append(Link(url=url, host=host, text=anchor))

    if html_body:
        extractor = _LinkExtractor()
        extractor.feed(html_body)
        for href, anchor in extractor.links:
            add(href, anchor)

    for match in URL_RE.findall(text_body):
        add(match)

    return links


def _host_of(url: str) -> str:
    # Strip scheme, then take everything before the first /, ? or #, and drop
    # any userinfo (the part before an @) and the port.
    rest = url.split("://", 1)[-1]
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    authority = authority.split("@")[-1]
    return authority.split(":")[0].lower()
