"""Tests for the command-line interface."""

import json
from pathlib import Path

from phishing_detector.cli import main

SAMPLES = Path(__file__).parent / "samples"


def test_phishing_sample_exit_code(capsys):
    code = main([str(SAMPLES / "phishing_example.eml"), "--no-ai"])
    assert code == 2
    assert "PHISHING" in capsys.readouterr().out


def test_legit_sample_exit_code(capsys):
    code = main([str(SAMPLES / "legit_example.eml"), "--no-ai"])
    assert code == 0


def test_missing_file_returns_error(capsys):
    assert main(["nope.eml", "--no-ai"]) == 3


def test_json_output_is_valid(capsys):
    main([str(SAMPLES / "phishing_example.eml"), "--no-ai", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["label"] == "phishing"