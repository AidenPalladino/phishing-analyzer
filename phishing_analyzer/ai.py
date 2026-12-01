"""Ask a local Ollama model for a second opinion. Everything stays on this
machine: no email content is sent to any outside service."""

from __future__ import annotations

import json
import os
import re

import requests

from .checks import Flag
from .parser import ParsedEmail

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.2")
VERDICTS = {"phishing", "suspicious", "safe"}

PROMPT = """You are a SOC analyst triaging a reported email.
Rule-based checks already found these red flags:
{flags}

Email:
Subject: {subject}
From: {sender}
Reply-To: {reply_to}
Links: {links}
Attachments: {attachments}
Body (truncated):
{body}

Decide if this email is phishing. Weigh the red flags, but use your own judgment:
a legitimate email can trip a minor rule, and an email with no red flags, matching
sender and link domains, and no requests for sensitive data is usually safe.
Mentioning a bank or account by itself is NOT suspicious.

Use this risk scale and keep risk_score consistent with your verdict:
- safe: 1-3
- suspicious: 4-6
- phishing: 7-10

Reply with ONLY a JSON object:
{{"verdict": "phishing" | "suspicious" | "safe",
  "risk_score": <integer 1-10>,
  "explanation": "<2-3 plain-English sentences a non-technical employee would understand>",
  "recommended_action": "<one short sentence>"}}"""


class AIUnavailable(Exception):
    pass


def _build_prompt(email: ParsedEmail, flags: list[Flag]) -> str:
    flag_text = "\n".join(f"- [{f.severity}] {f.message}" for f in flags) or "- none"
    return PROMPT.format(
        flags=flag_text,
        subject=email.subject or "(none)",
        sender=f"{email.from_name} <{email.from_addr}>",
        reply_to=email.reply_to or "(none)",
        links=", ".join(l.url for l in email.links[:10]) or "(none)",
        attachments=", ".join(email.attachments) or "(none)",
        body=email.body_text[:2500],
    )


# Small local models sometimes give a score that contradicts their own verdict
# (e.g. "safe" with risk 6). Keep the number inside the verdict's range.
SCORE_RANGES = {"safe": (1, 3), "suspicious": (4, 6), "phishing": (7, 10)}


def _fit_score_to_verdict(verdict: str, score: int) -> int:
    low, high = SCORE_RANGES[verdict]
    return max(low, min(high, score))


def parse_ai_json(text: str) -> dict:
    """Pull a valid result out of the model's reply, even if it adds extra text."""
    match = re.search(r"\{.*\}", text, re.S)
    if not match:
        raise ValueError("no JSON object in model reply")
    data = json.loads(match.group(0))

    verdict = str(data.get("verdict", "")).lower().strip()
    if verdict not in VERDICTS:
        raise ValueError(f"unexpected verdict: {verdict!r}")
    try:
        score = int(round(float(data.get("risk_score", 0))))
    except (TypeError, ValueError):
        score = 0
    return {
        "verdict": verdict,
        "risk_score": _fit_score_to_verdict(verdict, score),
        "explanation": str(data.get("explanation", "")).strip(),
        "recommended_action": str(data.get("recommended_action", "")).strip(),
    }


def ai_assess(email: ParsedEmail, flags: list[Flag], timeout: int = 120) -> dict:
    payload = {
        "model": OLLAMA_MODEL,
        "prompt": _build_prompt(email, flags),
        "format": "json",
        "stream": False,
        "options": {"temperature": 0},
    }
    try:
        resp = requests.post(f"{OLLAMA_URL}/api/generate", json=payload, timeout=timeout)
    except requests.RequestException as exc:
        raise AIUnavailable(
            f"Can't reach Ollama at {OLLAMA_URL}. Is the Ollama app running? ({exc.__class__.__name__})"
        ) from exc
    if resp.status_code == 404:
        raise AIUnavailable(f"Model '{OLLAMA_MODEL}' not found. Run: ollama pull {OLLAMA_MODEL}")
    resp.raise_for_status()

    reply = resp.json().get("response", "")
    try:
        return parse_ai_json(reply)
    except (ValueError, json.JSONDecodeError) as exc:
        raise AIUnavailable(f"The model returned something that wasn't valid JSON ({exc}).") from exc
