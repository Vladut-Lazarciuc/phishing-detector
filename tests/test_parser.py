"""Tests for the email parser."""

from pathlib import Path

import pytest

from phishing_detector.parser import parse_eml, parse_eml_bytes

SAMPLES = Path(__file__).parent / "samples"


def test_parses_basic_headers():
    email = parse_eml(SAMPLES / "phishing_example.eml")
    assert email.subject.startswith("URGENT")
    assert "paypa1-support.example" in email.from_header
    assert email.reply_to == "collect@free-mail.example"
    # Return-Path is not parsed as an address header by the stdlib,
    # so it keeps its angle brackets.
    assert email.return_path == "<bounce@mailer-xk29.example>"

def test_extracts_both_body_variants():
    email = parse_eml(SAMPLES / "phishing_example.eml")
    assert "verify" in email.body_text.lower()
    assert "<a href=" in email.body_html


def test_collects_authentication_results():
    email = parse_eml(SAMPLES / "phishing_example.eml")
    assert len(email.authentication_results) == 1
    assert "spf=fail" in email.authentication_results[0]


def test_missing_file_raises():
    with pytest.raises(FileNotFoundError):
        parse_eml(SAMPLES / "does_not_exist.eml")


def test_garbage_input_does_not_crash():
    # Hostile or broken input must never raise an unexpected exception.
    email = parse_eml_bytes(b"\x00\xff not an email at all \xfe")
    assert email.subject == ""
    assert email.attachments == []