"""Glue: parse -> rule checks -> local AI -> one combined report."""

from __future__ import annotations

from dataclasses import dataclass, field

from .ai import AIUnavailable, ai_assess
from .checks import Flag, rule_score, rule_verdict, run_all_checks
from .parser import ParsedEmail, parse_email


def score_to_verdict(score: int) -> str:
    """Same scale the AI is asked to use: 1-3 safe, 4-6 suspicious, 7-10 phishing."""
    if score >= 7:
        return "phishing"
    if score >= 4:
        return "suspicious"
    return "safe"


@dataclass
class Report:
    email: ParsedEmail
    flags: list[Flag]
    rule_score: int
    rule_verdict: str
    ai: dict | None = None
    ai_error: str | None = None
    final_verdict: str = ""
    final_score: int = 0
    notes: list[str] = field(default_factory=list)


def analyze(raw_email: str, use_ai: bool = True) -> Report:
    email = parse_email(raw_email)
    flags = run_all_checks(email)
    score = rule_score(flags)
    report = Report(email, flags, score, rule_verdict(score))

    if use_ai:
        try:
            report.ai = ai_assess(email, flags)
        except AIUnavailable as exc:
            report.ai_error = str(exc)

    if report.ai:
        # The final verdict comes from the combined score, so the label and the
        # number always agree. Average rounds half up (2.5 -> 3).
        report.final_score = int((score + report.ai["risk_score"]) / 2 + 0.5)
        report.final_verdict = score_to_verdict(report.final_score)

        # Guardrail: never let the AI wave away hard evidence.
        highs = sum(1 for f in flags if f.severity == "high")
        if report.final_verdict == "safe" and highs >= 2:
            report.final_verdict = "suspicious"
            report.notes.append("2+ high-severity rule flags kept this at least suspicious.")
        if report.ai["verdict"] != report.final_verdict:
            report.notes.append(
                f"The AI alone said {report.ai['verdict']}, but combined with the rule checks "
                f"the overall verdict is {report.final_verdict}.")
    else:
        report.final_score = score
        report.final_verdict = report.rule_verdict
        report.notes.append("AI unavailable: verdict is from the rule-based checks only.")
    return report
