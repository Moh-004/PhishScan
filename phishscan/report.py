"""Format a :class:`Report` as readable text or JSON."""

from __future__ import annotations

import json

from phishscan.model import Report, Severity

_ICON = {Severity.HIGH: "[!!]", Severity.MEDIUM: "[!]", Severity.LOW: "[~]", Severity.INFO: "[i]"}


def to_text(report: Report, colour: bool = False) -> str:
    e = report.email
    lines = [
        "=" * 60,
        "  PhishScan report",
        "=" * 60,
        f"  From:     {e.from_name + '  ' if e.from_name else ''}<{e.from_addr}>",
        f"  Subject:  {e.subject}",
        f"  Date:     {e.date}",
        f"  Links:    {len(e.links)}   Attachments: {len(e.attachments)}",
        "-" * 60,
        f"  VERDICT:  {report.verdict}   (risk score {report.score})",
        "-" * 60,
    ]

    if not report.findings:
        lines.append("  No suspicious indicators found.")
    for f in report.findings:
        text = f"  {_ICON[f.severity]} {f.severity.label.upper()}: {f.title}"
        lines.append(_paint(text, f.severity) if colour else text)
        lines.append(f"       {f.detail}")

    lines.append("=" * 60)
    lines.append("  Indicators are defanged (hxxp, [.]) so they're safe to copy.")
    lines.append("  A low score is not proof an email is safe. Use your judgement.")
    return "\n".join(lines)


def to_json(report: Report) -> str:
    e = report.email
    data = {
        "verdict": report.verdict,
        "score": report.score,
        "email": {
            "from": e.from_addr,
            "from_name": e.from_name,
            "reply_to": e.reply_to,
            "subject": e.subject,
            "date": e.date,
            "link_count": len(e.links),
            "attachment_count": len(e.attachments),
        },
        "attachments": [
            {"filename": a.filename, "sha256": a.sha256, "size": a.size} for a in e.attachments
        ],
        "findings": [
            {"check": f.check, "severity": f.severity.label, "title": f.title, "detail": f.detail}
            for f in report.findings
        ],
    }
    return json.dumps(data, indent=2)


def _paint(text: str, severity: Severity) -> str:
    code = {Severity.HIGH: "31", Severity.MEDIUM: "33", Severity.LOW: "36"}.get(severity, "0")
    return f"\033[{code}m{text}\033[0m"
