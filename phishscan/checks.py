"""The individual detection checks.

Each check is a small function that takes the parsed :class:`Email` and yields
zero or more :class:`Finding` objects. Keeping them separate makes each one easy
to test and easy to explain. New checks just get added to ``ALL_CHECKS`` at the
bottom.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from phishscan.domains import is_punycode, registered_domain, same_registered_domain
from phishscan.model import Email, Finding, Severity

# File extensions that can run code or are common malware carriers.
DANGEROUS_EXTS = {
    ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".jse", ".vbs",
    ".vbe", ".wsf", ".hta", ".jar", ".msi", ".ps1", ".lnk", ".reg", ".cpl",
}
MACRO_EXTS = {".docm", ".xlsm", ".pptm", ".dotm", ".xlm"}
ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".iso", ".img", ".gz", ".tar"}

# Well-known URL shorteners: not malicious in themselves, but they hide the
# real destination, which matters in a phishing email.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly",
}

URGENCY_PHRASES = [
    "verify your account", "suspended", "unusual activity", "confirm your",
    "update your payment", "within 24 hours", "act now", "immediately",
    "final warning", "your account will be", "click here to", "reset your password",
    "unauthorized", "locked", "validate your", "failure to",
]

IPV4_HOST_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def check_authentication(email: Email) -> Iterator[Finding]:
    """Read the SPF/DKIM/DMARC results the receiving server recorded."""
    ar = email.auth_results.lower()
    if not ar:
        yield Finding(
            "auth_missing", Severity.LOW,
            "No Authentication-Results header",
            "The receiving server didn't record SPF/DKIM/DMARC results, so sender "
            "authentication can't be confirmed from this file.",
        )
        return

    for mech, sev in (("dmarc", Severity.HIGH), ("spf", Severity.MEDIUM), ("dkim", Severity.MEDIUM)):
        if re.search(rf"{mech}=fail", ar):
            yield Finding(
                f"{mech}_fail", sev,
                f"{mech.upper()} failed",
                f"The header reports {mech}=fail, a sign the sender may be forged.",
            )


def check_reply_to(email: Email) -> Iterator[Finding]:
    if email.reply_to and not same_registered_domain(email.reply_to_domain, email.from_domain):
        yield Finding(
            "reply_to_mismatch", Severity.MEDIUM,
            "Reply-To points to a different domain",
            f"From is @{email.from_domain} but replies would go to "
            f"@{email.reply_to_domain}. Common in reply-chain and BEC scams.",
        )


def check_return_path(email: Email) -> Iterator[Finding]:
    if email.return_path and not same_registered_domain(email.return_path_domain, email.from_domain):
        yield Finding(
            "return_path_mismatch", Severity.LOW,
            "Envelope sender differs from From",
            f"Return-Path is @{email.return_path_domain} but From is "
            f"@{email.from_domain}. Can be legitimate (mailing lists) but worth noting.",
        )


def check_display_name_spoof(email: Email) -> Iterator[Finding]:
    """Catch a display name that contains an email whose domain isn't the real one."""
    embedded = re.search(r"[\w.+-]+@([\w.-]+)", email.from_name)
    if embedded and email.from_domain and not same_registered_domain(embedded.group(1), email.from_domain):
        yield Finding(
            "display_name_spoof", Severity.HIGH,
            "Display name impersonates another address",
            f"The From name shows '{email.from_name}' but the message actually "
            f"comes from @{email.from_domain}.",
        )


def check_from_punycode(email: Email) -> Iterator[Finding]:
    if email.from_domain and is_punycode(email.from_domain):
        yield Finding(
            "from_punycode", Severity.HIGH,
            "Sender domain uses punycode",
            f"@{email.from_domain} is an internationalised (xn--) domain, often "
            "used to mimic a real brand with lookalike characters.",
        )


def check_links(email: Email) -> Iterator[Finding]:
    for link in email.links:
        host = link.host

        if IPV4_HOST_RE.match(host):
            yield Finding(
                "link_ip", Severity.MEDIUM, "Link points to a raw IP address",
                f"{_defang(link.url)} uses an IP instead of a domain name.",
            )
        if is_punycode(host):
            yield Finding(
                "link_punycode", Severity.HIGH, "Link uses a punycode domain",
                f"{_defang(link.url)} uses an xn-- lookalike domain.",
            )
        if registered_domain(host) in SHORTENERS:
            yield Finding(
                "link_shortener", Severity.LOW, "Shortened link hides its destination",
                f"{_defang(link.url)} is a URL shortener.",
            )
        if "@" in link.url.split("://", 1)[-1].split("/", 1)[0]:
            yield Finding(
                "link_userinfo", Severity.MEDIUM, "Link contains an '@' trick",
                f"{_defang(link.url)} puts text before an @ to disguise the real host.",
            )

        # Link text claims one domain, href goes to another.
        shown = re.search(r"[\w.-]+\.[a-z]{2,}", link.text.lower())
        if shown and host and not same_registered_domain(shown.group(0), host):
            yield Finding(
                "link_text_mismatch", Severity.HIGH, "Link text doesn't match its destination",
                f"The link reads '{link.text.strip()[:60]}' but actually goes to "
                f"{_defang(link.url)}.",
            )


def check_attachments(email: Email) -> Iterator[Finding]:
    for att in email.attachments:
        name = att.filename.lower()
        ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
        # Double extension like invoice.pdf.exe
        parts = name.split(".")
        double = len(parts) >= 3 and f".{parts[-2]}" in {".pdf", ".doc", ".xls", ".jpg", ".txt"}

        if ext in DANGEROUS_EXTS:
            yield Finding(
                "attach_executable", Severity.HIGH, f"Executable attachment: {att.filename}",
                f"{ext} files can run code. SHA-256 {att.sha256[:16]}…",
            )
        elif ext in MACRO_EXTS:
            yield Finding(
                "attach_macro", Severity.MEDIUM, f"Macro-enabled document: {att.filename}",
                f"{ext} files can carry macros. SHA-256 {att.sha256[:16]}…",
            )
        elif ext in ARCHIVE_EXTS:
            yield Finding(
                "attach_archive", Severity.LOW, f"Archive attachment: {att.filename}",
                f"Archives are often used to smuggle executables past filters. "
                f"SHA-256 {att.sha256[:16]}…",
            )
        if double:
            yield Finding(
                "attach_double_ext", Severity.HIGH, f"Double extension: {att.filename}",
                "A fake extension hides the real file type.",
            )


def check_urgency(email: Email) -> Iterator[Finding]:
    haystack = f"{email.subject}\n{email.text_body}".lower()
    hits = sorted({p for p in URGENCY_PHRASES if p in haystack})
    if len(hits) >= 2:
        yield Finding(
            "urgency_language", Severity.LOW, "Pressure / urgency language",
            "Phrases often seen in phishing: " + ", ".join(f'"{h}"' for h in hits[:5]) + ".",
        )


def _defang(url: str) -> str:
    """Make a URL safe to print and copy: hxxp and bracketed dots."""
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


ALL_CHECKS = (
    check_authentication,
    check_reply_to,
    check_return_path,
    check_display_name_spoof,
    check_from_punycode,
    check_links,
    check_attachments,
    check_urgency,
)
