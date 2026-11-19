"""Feature extraction module.

Runs deterministic (rule-based) checks on a ParsedEmail and returns a list
of Indicator objects. Nothing here contacts the network: URLs found in the
email are treated purely as text and are never fetched or opened.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from email.utils import parseaddr
from pathlib import PurePath
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from phishing_detector.parser import ParsedEmail

# Used to sort findings so the most serious ones come first.
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}

# Brands that attackers commonly impersonate. Extend this list freely.
BRANDS = (
    "paypal", "microsoft", "google", "apple", "amazon", "netflix",
    "facebook", "instagram", "linkedin", "fedex", "dhl", "raiffeisen",
)

URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly"}

# Stored WITHOUT diacritics: the email text is normalized before matching.
URGENCY_PHRASES = (
    # English
    "urgent", "immediately", "within 24 hours", "account will be suspended",
    "suspended", "verify your account", "confirm your identity",
    "unusual activity", "final notice", "act now",
    # Romanian
    "imediat", "in 24 de ore", "contul dumneavoastra va fi suspendat",
    "verificati contul", "activitate neobisnuita", "ultima notificare",
)

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".jar",
    ".iso", ".lnk", ".docm", ".xlsm", ".html", ".htm",
}

_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
# Common "leetspeak" substitutions used in lookalike domains (paypa1 -> paypal).
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a"})


@dataclass(frozen=True)
class Indicator:
    """A single piece of evidence found in an email."""

    name: str          # machine-readable id, e.g. "spf_fail"
    severity: str      # "low" | "medium" | "high"
    description: str   # human-readable explanation
    evidence: str = "" # the concrete value that triggered the finding


@dataclass(frozen=True)
class Link:
    """A URL found in the email, with the text a human would see (if any)."""

    url: str
    display_text: str = ""


# ---------------------------------------------------------------- helpers

def extract_domain(header_value: str) -> str:
    """Return the lowercase domain of an address header, or "" if none."""
    _, address = parseaddr(header_value)
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().lower()


def _hostname(url: str) -> str | None:
    """Return the lowercase hostname of a URL, or None if it is malformed."""
    try:
        return urlparse(url).hostname
    except ValueError:  # e.g. broken IPv6 brackets in a hostile URL
        return None


def _same_site(a: str, b: str) -> bool:
    """True if two hostnames are equal or one is a subdomain of the other.

    Note: "paypal.com.evil.example" is NOT a subdomain of "paypal.com",
    because the check looks at how the name ENDS, not where it contains.
    """
    a, b = a.removeprefix("www."), b.removeprefix("www.")
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def _lookalike_brand(host: str) -> str | None:
    """Return the brand a hostname imitates via digit substitution, if any."""
    normalized = host.translate(_LEET)
    for brand in BRANDS:
        # The brand appears only AFTER normalization: "paypa1" -> "paypal".
        if brand in normalized and brand not in host:
            return brand
    return None


def _strip_diacritics(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(c for c in decomposed if not unicodedata.combining(c))


# ----------------------------------------------------------- link extraction

def extract_links(email: ParsedEmail) -> list[Link]:
    """Collect links from the HTML body (with display text) and plain text."""
    links: list[Link] = []

    if email.body_html:
        # html.parser is built in and tolerant of broken HTML.
        soup = BeautifulSoup(email.body_html, "html.parser")
        for anchor in soup.find_all("a", href=True):
            href = anchor["href"].strip()
            if href.lower().startswith(("http://", "https://")):
                links.append(Link(href, anchor.get_text(" ", strip=True)))

    for url in _URL_RE.findall(email.body_text):
        links.append(Link(url.rstrip(".,;:!?")))

    # dict.fromkeys removes duplicates while keeping the original order.
    return list(dict.fromkeys(links))


# ------------------------------------------------------------------- checks

def check_sender_mismatch(email: ParsedEmail) -> list[Indicator]:
    """Compare From, Reply-To and Return-Path, and inspect the display name."""
    findings: list[Indicator] = []
    display_name, _ = parseaddr(email.from_header)
    from_domain = extract_domain(email.from_header)

    if not from_domain:
        return [Indicator("missing_from_domain", "medium",
                          "The From header has no valid email address.",
                          email.from_header)]

    # Display-name spoofing: the human-readable name claims a brand,
    # but the real sending domain has nothing to do with it.
    for brand in BRANDS:
        if brand in display_name.lower() and brand not in from_domain:
            findings.append(Indicator(
                "display_name_spoof", "high",
                f"Display name mentions '{brand}' but the domain does not.",
                f"{display_name} <...@{from_domain}>"))
            break

    reply_domain = extract_domain(email.reply_to)
    if reply_domain and not _same_site(from_domain, reply_domain):
        findings.append(Indicator(
            "reply_to_mismatch", "medium",
            "Replies would go to a different domain than the sender.",
            f"From: {from_domain} | Reply-To: {reply_domain}"))

    path_domain = extract_domain(email.return_path)
    if path_domain and not _same_site(from_domain, path_domain):
        # Only "low": legitimate bulk-mail services do this routinely.
        findings.append(Indicator(
            "return_path_mismatch", "low",
            "Return-Path domain differs from the From domain.",
            f"From: {from_domain} | Return-Path: {path_domain}"))

    return findings


def check_authentication(email: ParsedEmail) -> list[Indicator]:
    """Read SPF / DKIM / DMARC verdicts from Authentication-Results."""
    if not email.authentication_results:
        return [Indicator("no_authentication_results", "low",
                          "No Authentication-Results header: sender "
                          "authenticity could not be verified.")]

    # setdefault keeps the FIRST verdict per mechanism. The topmost header is
    # the one added last, i.e. by the server that received the email. Headers
    # further down could have been forged by the sender.
    verdicts: dict[str, str] = {}
    for header in email.authentication_results:
        for mechanism, verdict in _AUTH_RE.findall(header):
            verdicts.setdefault(mechanism.lower(), verdict.lower())

    findings: list[Indicator] = []
    for mechanism, verdict in verdicts.items():
        if verdict in ("fail", "permerror"):
            severity = "high"
        elif verdict in ("softfail", "none", "neutral", "temperror"):
            severity = "medium"
        else:  # "pass" or anything unknown: nothing to report
            continue
        findings.append(Indicator(
            f"{mechanism}_{verdict}", severity,
            f"{mechanism.upper()} result was '{verdict}'.",
            f"{mechanism}={verdict}"))
    return findings


def _host_from_display(text: str) -> str | None:
    """If the visible link text looks like a URL, return its hostname."""
    text = text.strip()
    if not re.match(r"^(https?://|www\.)", text, re.IGNORECASE):
        return None
    if text.lower().startswith("www."):
        text = "http://" + text
    return _hostname(text)


def check_link_mismatch(links: list[Link]) -> list[Indicator]:
    """Flag links whose visible text shows one site but lead to another."""
    findings: list[Indicator] = []
    for link in links:
        shown = _host_from_display(link.display_text)
        real = _hostname(link.url)
        if shown and real and not _same_site(shown, real):
            findings.append(Indicator(
                "link_text_mismatch", "high",
                "Link text shows one domain but the link goes to another.",
                f"shown: {shown} | actual: {real}"))
    return findings


def check_suspicious_urls(links: list[Link]) -> list[Indicator]:
    """Look for structural red flags in the URLs themselves."""
    findings: list[Indicator] = []
    for link in links:
        host = _hostname(link.url)
        if not host:
            continue

        try:
            ipaddress.ip_address(host)
            findings.append(Indicator("ip_address_url", "high",
                                      "URL uses a raw IP address, not a domain.",
                                      link.url))
        except ValueError:
            pass  # not an IP address: the normal case

        if urlparse(link.url).username is not None:
            # https://paypal.com@evil.example really goes to evil.example.
            findings.append(Indicator("userinfo_in_url", "high",
                                      "URL hides its real host behind a "
                                      "'user@' prefix.", link.url))

        if "xn--" in host:
            findings.append(Indicator("punycode_domain", "medium",
                                      "Internationalized (punycode) domain, "
                                      "often used for lookalike characters.",
                                      host))

        if host in URL_SHORTENERS:
            findings.append(Indicator("url_shortener", "low",
                                      "URL shortener hides the destination.",
                                      host))

        if host.count(".") >= 4:
            findings.append(Indicator("many_subdomains", "low",
                                      "Unusually deep subdomain nesting.",
                                      host))

        brand = _lookalike_brand(host)
        if brand:
            findings.append(Indicator("lookalike_domain", "high",
                                      f"Domain imitates '{brand}' using "
                                      "look-alike characters.", host))

        if link.url.lower().startswith("http://"):
            findings.append(Indicator("insecure_http", "low",
                                      "Link does not use HTTPS.", link.url))
    return findings


def check_urgency_language(email: ParsedEmail) -> list[Indicator]:
    """Count pressure phrases in the subject and plain-text body."""
    text = _strip_diacritics(f"{email.subject} {email.body_text}").lower()
    matched = [p for p in URGENCY_PHRASES if p in text]
    if not matched:
        return []
    # Capped at "medium": legitimate emails also say "urgent" sometimes.
    severity = "medium" if len(matched) >= 2 else "low"
    return [Indicator("urgency_language", severity,
                      "Text uses pressure or threat language.",
                      ", ".join(matched))]


def check_attachments(email: ParsedEmail) -> list[Indicator]:
    """Flag attachment types that can execute code. Metadata only."""
    findings: list[Indicator] = []
    for attachment in email.attachments:
        name = attachment["filename"].lower()
        suffixes = PurePath(name).suffixes
        if suffixes and suffixes[-1] in RISKY_EXTENSIONS:
            note = " (double extension)" if len(suffixes) >= 2 else ""
            findings.append(Indicator("risky_attachment", "high",
                                      "Attachment type can execute code"
                                      + note + ".", name))
    return findings


# -------------------------------------------------------------- entry point

def analyze(email: ParsedEmail) -> list[Indicator]:
    """Run every check and return findings, most severe first."""
    links = extract_links(email)
    findings = [
        *check_sender_mismatch(email),
        *check_authentication(email),
        *check_link_mismatch(links),
        *check_suspicious_urls(links),
        *check_urgency_language(email),
        *check_attachments(email),
    ]
    unique = dict.fromkeys(findings)  # drop exact duplicates, keep order
    return sorted(unique, key=lambda i: SEVERITY_ORDER[i.severity], reverse=True)