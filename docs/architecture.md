# Architecture

## Module overview

| Module | Responsibility |
|---|---|
| `parser.py` | Reads a raw `.eml` and returns a `ParsedEmail` dataclass. Extraction only, no analysis. |
| `features.py` | Rule-based checks. Returns a list of `Indicator` objects sorted by severity. |
| `ai_analyzer.py` | Builds a defensive prompt, calls the local Ollama model, validates the JSON answer. |
| `verdict.py` | Combines indicators and AI opinion into a score and a final label. |
| `cli.py` | Command-line interface, report formatting, exit codes. |

Data flows in one direction: `ParsedEmail -> list[Indicator] -> AIAnalysis -> Verdict`.
Each module depends only on the ones before it, so each can be tested in isolation.

## Key design decisions

1. **Two layers instead of "ask the LLM".** Rules are explainable and
   reproducible; the LLM covers language and intent. Neither is trusted alone.
2. **AI cannot lower the verdict.** Mitigates a successful prompt injection.
   Enforced explicitly in `compute_verdict` and covered by a test.
3. **Fail safe.** If the LLM is unreachable or returns invalid output, the
   tool reports it and uses the rules only. It never assumes "safe".
4. **Untrusted input everywhere.** The email body, headers and even the
   "evidence" strings passed to the LLM are treated as attacker-controlled.
5. **No network access to email content.** URLs are never fetched;
   attachments are never saved.
6. **Standard library first.** HTTP uses `urllib`, parsing uses `email`.
   The only runtime dependency is `beautifulsoup4` (for HTML links).
7. **Severity-weighted score.** Low/medium/high indicators add 5/15/30 points;
   the AI adds up to 30 points scaled by its confidence. Thresholds: 25 =
   suspicious, 60 = phishing. These values are heuristics and can be tuned.

## Scoring

| Severity | Points |
|---|---|
| low | 5 |
| medium | 15 |
| high | 30 |

Rule score is capped at 100. The AI bonus is `30 * confidence / 100` for
`phishing` and `15 * confidence / 100` for `suspicious`.

## Testing strategy

- Parser and features: real `.eml` samples in `tests/samples/` (fictional
  domains only, using the reserved `.example` TLD).
- AI analyzer: the model call (`_chat`) is mocked, so tests are fast and
  deterministic. Tests cover valid output, invalid verdicts, non-JSON output,
  confidence clamping and delimiter escaping.
- Verdict: includes a test simulating a fully "fooled" AI.
- CLI: exit codes and JSON output, run with `--no-ai`.