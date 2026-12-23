"""Small helpers for comparing domains.

Working out the "registered" domain (e.g. ``mail.google.com`` -> ``google.com``)
is what lets us tell a real reply-to apart from a spoofed one. The proper way is
Mozilla's Public Suffix List, but that needs a download, so this uses a short
built-in list of common multi-part suffixes. It covers the usual cases and is
easy to explain; the limitation is noted in the README.
"""

from __future__ import annotations

# Suffixes made of two labels, e.g. "co.uk". Anything not here is treated as a
# normal single-label TLD like ".com".
MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "co.jp", "co.kr", "co.za", "co.in", "com.br", "com.mx",
    "com.sg", "com.hk", "com.tr", "com.cn",
}


def registered_domain(host: str) -> str:
    """Return the registrable part of a hostname, lower-cased.

    ``mail.google.co.uk`` -> ``google.co.uk``; ``google.com`` -> ``google.com``.
    Returns the input lower-cased if it has too few labels to reduce.
    """
    host = host.strip().strip(".").lower()
    labels = host.split(".")
    if len(labels) < 2:
        return host

    last_two = ".".join(labels[-2:])
    if last_two in MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def same_registered_domain(a: str, b: str) -> bool:
    return bool(a) and bool(b) and registered_domain(a) == registered_domain(b)


def is_punycode(host: str) -> bool:
    """True if any label is punycode (``xn--``), used to fake lookalike domains."""
    return any(label.startswith("xn--") for label in host.lower().split("."))
