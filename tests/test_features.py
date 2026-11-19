"""Tests for feature extraction."""

from pathlib import Path

from phishing_detector.features import (
    Link,
    analyze,
    check_suspicious_urls,
    extract_domain,
)
from phishing_detector.parser import parse_eml

SAMPLES = Path(__file__).parent / "samples"


def _names(filename: str) -> set[str]:
    return {i.name for i in analyze(parse_eml(SAMPLES / filename))}


def test_extract_domain_handles_display_names():
    assert extract_domain('"PayPal" <service@Example.COM>') == "example.com"
    assert extract_domain("not an address") == ""


def test_phishing_sample_triggers_core_indicators():
    names = _names("phishing_example.eml")
    expected = {
        "display_name_spoof",
        "reply_to_mismatch",
        "spf_fail",
        "dmarc_fail",
        "link_text_mismatch",
        "lookalike_domain",
        "urgency_language",
    }
    assert expected <= names  # every expected name must be present


def test_legit_sample_has_no_findings():
    assert analyze(parse_eml(SAMPLES / "legit_example.eml")) == []


def test_findings_are_sorted_most_severe_first():
    findings = analyze(parse_eml(SAMPLES / "phishing_example.eml"))
    assert findings[0].severity == "high"
    assert findings[-1].severity != "high"


def test_ip_address_url_is_high():
    findings = check_suspicious_urls([Link("http://192.0.2.10/login")])
    assert any(f.name == "ip_address_url" and f.severity == "high" for f in findings)


def test_userinfo_trick_is_detected():
    findings = check_suspicious_urls([Link("https://paypal.com@evil.example/x")])
    assert any(f.name == "userinfo_in_url" for f in findings)


def test_real_brand_domain_is_not_lookalike():
    findings = check_suspicious_urls([Link("https://www.paypal.com/signin")])
    assert not any(f.name == "lookalike_domain" for f in findings)