"""Run every check over a parsed email and collect the findings."""

from __future__ import annotations

from phishscan.checks import ALL_CHECKS
from phishscan.model import Email, Report


def analyze(email: Email) -> Report:
    report = Report(email=email)
    for check in ALL_CHECKS:
        report.findings.extend(check(email))
    # Show the most serious findings first.
    report.findings.sort(key=lambda f: int(f.severity), reverse=True)
    return report
