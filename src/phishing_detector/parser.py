"""Email parser module.

Reads a raw .eml file and converts it into a structured ParsedEmail object.
This module only EXTRACTS data. It never analyzes, opens links, or saves
attachments: all untrusted content is treated as plain text.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path


@dataclass
class ParsedEmail:
    """Structured representation of an email, ready for analysis."""

    subject: str = ""
    from_header: str = ""
    to_header: str = ""
    reply_to: str = ""
    return_path: str = ""
    date: str = ""
    message_id: str = ""
    # Received headers, in the order they appear in the file (newest first).
    received: list[str] = field(default_factory=list)
    # SPF / DKIM / DMARC results added by the receiving mail server.
    authentication_results: list[str] = field(default_factory=list)
    body_text: str = ""
    body_html: str = ""
    # Attachment metadata only (filename, content type). Never the content.
    attachments: list[dict[str, str]] = field(default_factory=list)
    # Every header as (name, value), kept for later analysis steps.
    headers: list[tuple[str, str]] = field(default_factory=list)


def _clean(value: object) -> str:
    """Convert a header value to a single-line string.

    Headers can be folded across several lines; split()/join() collapses
    all whitespace (including newlines) into single spaces.
    """
    if value is None:
        return ""
    return " ".join(str(value).split())


def _safe_get_content(part: EmailMessage | None) -> str:
    """Return the decoded text of a MIME part, or "" if it cannot be decoded.

    Malicious emails often declare wrong or unknown charsets. We must not
    crash on them, so decoding errors are swallowed and an empty string
    is returned.
    """
    if part is None:
        return ""
    try:
        return part.get_content()
    except (LookupError, UnicodeDecodeError, ValueError):
        return ""


def parse_eml_bytes(raw: bytes) -> ParsedEmail:
    """Parse raw email bytes into a ParsedEmail."""
    # policy.default gives us the modern API: decoded headers and
    # get_body() / iter_attachments() helpers.
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)

    # get_body() picks the best matching part of a (possibly nested)
    # multipart message. We ask for each variant separately.
    body_text = _safe_get_content(msg.get_body(preferencelist=("plain",)))
    body_html = _safe_get_content(msg.get_body(preferencelist=("html",)))

    attachments = [
        {
            "filename": part.get_filename() or "(unnamed)",
            "content_type": part.get_content_type(),
        }
        for part in msg.iter_attachments()
    ]

    return ParsedEmail(
        subject=_clean(msg["Subject"]),
        from_header=_clean(msg["From"]),
        to_header=_clean(msg["To"]),
        reply_to=_clean(msg["Reply-To"]),
        return_path=_clean(msg["Return-Path"]),
        date=_clean(msg["Date"]),
        message_id=_clean(msg["Message-ID"]),
        received=[_clean(h) for h in msg.get_all("Received", [])],
        authentication_results=[
            _clean(h) for h in msg.get_all("Authentication-Results", [])
        ],
        body_text=body_text,
        body_html=body_html,
        attachments=attachments,
        headers=[(name, _clean(value)) for name, value in msg.items()],
    )


def parse_eml(path: str | Path) -> ParsedEmail:
    """Read an .eml file from disk and parse it."""
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Email file not found: {path}")
    return parse_eml_bytes(path.read_bytes())