"""Phishing email analyzer: rule-based checks plus a local AI second opinion."""

from .analyze import Report, analyze

__all__ = ["analyze", "Report"]
