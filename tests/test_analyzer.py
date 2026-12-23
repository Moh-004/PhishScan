"""End-to-end tests against the sample .eml files."""

from pathlib import Path

import pytest

from phishscan.analyzer import analyze
from phishscan.parser import parse_file
from phishscan.report import to_json, to_text

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def report_for(name):
    return analyze(parse_file(str(SAMPLES / name)))


def test_phishing_sample_is_high_risk():
    report = report_for("phishing_paypal.eml")
    assert report.verdict == "High risk"
    checks = {f.check for f in report.findings}
    assert {"dmarc_fail", "display_name_spoof", "link_text_mismatch", "attach_executable"} <= checks


def test_legit_sample_is_clean():
    report = report_for("legit_standup.eml")
    assert report.score == 0
    assert report.verdict == "Looks clean"


def test_mixed_sample_is_suspicious():
    report = report_for("mixed_hr.eml")
    assert report.verdict == "Suspicious"


def test_findings_sorted_by_severity():
    findings = report_for("phishing_paypal.eml").findings
    severities = [int(f.severity) for f in findings]
    assert severities == sorted(severities, reverse=True)


@pytest.mark.parametrize("name", ["phishing_paypal.eml", "legit_standup.eml", "mixed_hr.eml"])
def test_outputs_render(name):
    report = report_for(name)
    assert "PhishScan report" in to_text(report)
    import json

    data = json.loads(to_json(report))
    assert data["verdict"] == report.verdict


def test_report_defangs_urls():
    # The raw http:// should never appear in the text report; it's defanged to hxxp.
    text = to_text(report_for("phishing_paypal.eml"))
    assert "http://198.51.100.23" not in text
    assert "hxxp://198[.]51[.]100[.]23" in text
