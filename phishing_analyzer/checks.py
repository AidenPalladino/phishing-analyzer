"""Rule-based phishing checks. Text analysis only: nothing here visits a URL
or opens an attachment."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from .parser import ParsedEmail


@dataclass
class Flag:
    category: str   # Header, Link, Attachment, Language
    severity: str   # high, medium, low
    message: str


WEIGHTS = {"high": 3, "medium": 2, "low": 1}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc",
}

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".jar", ".msi",
    ".hta", ".iso", ".img", ".lnk", ".html", ".htm", ".zip", ".rar", ".7z",
    ".docm", ".xlsm", ".pptm",
}

URGENCY_PHRASES = [
    "act now", "immediately", "within 24 hours", "urgent", "final notice",
    "account will be suspended", "account has been suspended", "account locked",
    "unusual activity", "suspicious activity", "verify your account",
    "confirm your identity", "update your payment", "password will expire",
    "reset your password", "login to avoid", "failure to comply",
]
CREDENTIAL_PHRASES = [
    "enter your password", "confirm your password", "social security",
    "bank account number", "credit card number", "login credentials",
    "verify your login", "sign in to verify",
]

# Character swaps attackers use in lookalike domains (paypa1 -> paypal).
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t"})


def registrable_domain(host: str) -> str:
    """Rough 'example.com' from 'mail.example.com' (good enough for a demo)."""
    host = host.lower().strip(".")
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "ac", "gov"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def domain_of(addr: str) -> str:
    return registrable_domain(addr.split("@")[-1]) if "@" in addr else ""


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _looks_like_url(text: str) -> bool:
    return bool(re.match(r"^(https?://)?([\w-]+\.)+[a-z]{2,}(/\S*)?$", text.strip(), re.I))


def check_headers(email: ParsedEmail) -> list[Flag]:
    flags: list[Flag] = []
    sender = domain_of(email.from_addr)

    if email.reply_to and domain_of(email.reply_to) != sender:
        flags.append(Flag("Header", "high",
            f"Reply-To ({email.reply_to}) goes to a different domain than the sender ({email.from_addr})."))
    if email.return_path and domain_of(email.return_path) != sender:
        flags.append(Flag("Header", "medium",
            f"Return-Path ({email.return_path}) doesn't match the sender's domain."))

    auth = email.auth_results.lower()
    for proto in ("spf", "dkim", "dmarc"):
        m = re.search(rf"{proto}=(\w+)", auth)
        if m and m.group(1) in {"fail", "softfail", "none", "permerror"}:
            sev = "high" if m.group(1) in {"fail", "permerror"} else "medium"
            flags.append(Flag("Header", sev, f"{proto.upper()} check result: {m.group(1)}."))

    # Display name claims a brand/domain the address doesn't belong to.
    name = email.from_name.lower()
    m = re.search(r"([\w-]+\.[a-z]{2,6})\b", name)
    if m and registrable_domain(m.group(1)) != sender:
        flags.append(Flag("Header", "high",
            f"Display name mentions '{m.group(1)}' but the email comes from {sender}."))

    # Sender domain borrows the recipient's company name (ridgefield-helpdesk vs ridgefield).
    to_dom = domain_of(email.to_addr)
    to_label = to_dom.split(".")[0]
    if to_dom and sender != to_dom and len(to_label) >= 4 and to_label in sender:
        flags.append(Flag("Header", "high",
            f"Sender domain '{sender}' imitates your organization's domain ({to_dom}) but isn't it."))

    sender_label = sender.split(".")[0]
    if sender_label and sender_label.translate(HOMOGLYPHS) != sender_label:
        flags.append(Flag("Header", "high",
            f"Sender domain '{sender}' swaps letters for numbers (looks like '{sender_label.translate(HOMOGLYPHS)}')."))
    return flags


def check_links(email: ParsedEmail) -> list[Flag]:
    flags: list[Flag] = []
    sender = domain_of(email.from_addr)

    for link in email.links:
        parsed = urlparse(link.url)
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        reg = registrable_domain(host)
        label = reg.split(".")[0]
        short = link.url if len(link.url) <= 70 else link.url[:67] + "..."

        if _is_ip(host):
            flags.append(Flag("Link", "high", f"Link points to a raw IP address instead of a domain: {short}"))
            if parsed.scheme == "http":
                flags.append(Flag("Link", "low", f"Link is not encrypted (http, not https): {short}"))
            continue
        if reg in URL_SHORTENERS:
            flags.append(Flag("Link", "medium", f"Link uses a URL shortener that hides the real destination: {short}"))
        if host.startswith("xn--") or ".xn--" in host:
            flags.append(Flag("Link", "high", f"Link uses a punycode domain that can imitate real characters: {host}"))
        if label and label.translate(HOMOGLYPHS) != label:
            flags.append(Flag("Link", "high",
                f"Link domain '{reg}' swaps letters for numbers (looks like '{label.translate(HOMOGLYPHS)}')."))
        if "@" in parsed.netloc:
            flags.append(Flag("Link", "high", f"Link hides its real destination with an '@' trick: {short}"))
        if host.count(".") >= 4:
            flags.append(Flag("Link", "low", f"Link has an unusually deep subdomain chain: {host}"))
        if parsed.scheme == "http":
            flags.append(Flag("Link", "low", f"Link is not encrypted (http, not https): {short}"))

        if link.text and _looks_like_url(link.text):
            shown = link.text if "://" in link.text else "http://" + link.text
            shown_host = urlparse(shown).hostname or ""
            if shown_host and registrable_domain(shown_host) != reg:
                flags.append(Flag("Link", "high",
                    f"Link text shows '{link.text}' but actually goes to {reg}."))
        elif sender and reg != sender and any(w in link.text.lower() for w in ("verify", "login", "log in", "sign in", "update", "confirm", "secure")):
            flags.append(Flag("Link", "medium",
                f"'{link.text}' button leads to {reg}, not the sender's domain ({sender})."))
    return flags


def check_attachments(email: ParsedEmail) -> list[Flag]:
    flags: list[Flag] = []
    for name in email.attachments:
        lower = name.lower()
        exts = re.findall(r"\.[a-z0-9]{2,4}", lower)
        if exts and exts[-1] in RISKY_EXTENSIONS:
            flags.append(Flag("Attachment", "high", f"Risky attachment type: {name}"))
        if len(exts) >= 2 and exts[-2] in {".pdf", ".doc", ".docx", ".jpg", ".png", ".xlsx", ".txt"}:
            flags.append(Flag("Attachment", "high", f"Double extension disguises the real file type: {name}"))
    return flags


def check_language(email: ParsedEmail) -> list[Flag]:
    flags: list[Flag] = []
    text = f"{email.subject}\n{email.body_text}".lower()
    urgent = [p for p in URGENCY_PHRASES if p in text]
    creds = [p for p in CREDENTIAL_PHRASES if p in text]
    if urgent:
        flags.append(Flag("Language", "medium" if len(urgent) > 1 else "low",
            "Pressure or urgency language: " + ", ".join(f'"{p}"' for p in urgent[:4])))
    if creds:
        flags.append(Flag("Language", "high",
            "Asks for sensitive information: " + ", ".join(f'"{p}"' for p in creds[:4])))
    return flags


def run_all_checks(email: ParsedEmail) -> list[Flag]:
    return check_headers(email) + check_links(email) + check_attachments(email) + check_language(email)


def rule_score(flags: list[Flag]) -> int:
    """0-10 risk score from the rule-based flags alone."""
    return min(10, sum(WEIGHTS[f.severity] for f in flags))


def rule_verdict(score: int) -> str:
    if score >= 6:
        return "phishing"
    if score >= 3:
        return "suspicious"
    return "safe"
