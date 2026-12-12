"""Command-line interface for the phishing detector."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from phishing_detector.ai_analyzer import AIAnalysisError, analyze_with_ai
from phishing_detector.features import analyze
from phishing_detector.parser import parse_eml
from phishing_detector.verdict import Verdict, compute_verdict

# Exit codes make the tool usable in scripts: 0 = OK, 1 = suspicious,
# 2 = phishing, 3 = could not process the file.
EXIT_CODES = {"legitimate": 0, "suspicious": 1, "phishing": 2}
EXIT_ERROR = 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishing-detector",
        description="Analyze an .eml file for phishing indicators "
                    "(rule-based checks + optional local LLM).",
    )
    parser.add_argument("file", help="path to the .eml file")
    parser.add_argument("--no-ai", action="store_true",
                        help="skip the LLM step and use only the rules")
    parser.add_argument("--model", default=None,
                        help="Ollama model name (default: OLLAMA_MODEL or llama3.2)")
    parser.add_argument("--json", action="store_true", dest="as_json",
                        help="print the result as JSON")
    return parser


def format_report(verdict: Verdict) -> str:
    """Build a human-readable report."""
    lines = [
        f"Verdict: {verdict.label.upper()}  (score {verdict.score}/100, "
        f"rules alone: {verdict.rule_score})",
        "",
    ]
    if verdict.indicators:
        lines.append("Indicators found:")
        for item in verdict.indicators:
            lines.append(f"  [{item.severity.upper():6}] {item.name}")
            if item.evidence:
                lines.append(f"           {item.evidence}")
    else:
        lines.append("No indicators found.")

    if verdict.ai:
        lines += ["", f"AI opinion: {verdict.ai.verdict} "
                      f"(confidence {verdict.ai.confidence}%)",
                  f"  {verdict.ai.summary}"]

    for note in verdict.notes:
        lines += ["", f"Note: {note}"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        email = parse_eml(args.file)
    except (FileNotFoundError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    indicators = analyze(email)

    ai = None
    notes: list[str] = []
    if args.no_ai:
        notes.append("AI analysis skipped (--no-ai). Result based on rules only.")
    else:
        try:
            ai = analyze_with_ai(email, indicators, model=args.model)
        except AIAnalysisError as exc:
            # Fail safe: never claim "safe" because the AI was unavailable.
            notes.append(f"AI analysis unavailable ({exc}). "
                         "Result based on rules only.")

    verdict = compute_verdict(indicators, ai, notes)

    if args.as_json:
        print(json.dumps(asdict(verdict), indent=2, ensure_ascii=False))
    else:
        print(format_report(verdict))

    return EXIT_CODES[verdict.label]


if __name__ == "__main__":
    sys.exit(main())