"""Run with:  python -m pytest"""

from pathlib import Path

import pytest

from phishing_analyzer import analyze
from phishing_analyzer.ai import parse_ai_json

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def run(name):
    return analyze((SAMPLES / name).read_text(encoding="utf-8"), use_ai=False)


def test_legit_email_is_safe():
    r = run("legit.eml")
    assert r.flags == []
    assert r.final_verdict == "safe"


def test_obvious_phish_is_caught():
    r = run("obvious_phish.eml")
    assert r.final_verdict == "phishing"
    messages = " ".join(f.message for f in r.flags)
    assert "raw IP address" in messages
    assert "Double extension" in messages
    assert "swaps letters for numbers" in messages


def test_subtle_phish_is_caught():
    r = run("subtle_phish.eml")
    assert r.final_verdict in {"phishing", "suspicious"}
    messages = " ".join(f.message for f in r.flags)
    assert "Link text shows" in messages
    assert "imitates your organization" in messages


def test_ai_json_parsing_handles_extra_text():
    out = parse_ai_json('Here you go: {"verdict": "Phishing", "risk_score": "8", '
                        '"explanation": "x", "recommended_action": "y"}')
    assert out["verdict"] == "phishing" and out["risk_score"] == 8


def test_ai_json_rejects_bad_verdict():
    with pytest.raises(ValueError):
        parse_ai_json('{"verdict": "maybe", "risk_score": 5}')


def test_ai_score_is_kept_consistent_with_verdict():
    out = parse_ai_json('{"verdict": "safe", "risk_score": 6, "explanation": "x", "recommended_action": "y"}')
    assert out["risk_score"] == 3
    out = parse_ai_json('{"verdict": "phishing", "risk_score": 2, "explanation": "x", "recommended_action": "y"}')
    assert out["risk_score"] == 7


def test_final_verdict_matches_combined_score(monkeypatch):
    import importlib
    an = importlib.import_module("phishing_analyzer.analyze")
    monkeypatch.setattr(an, "ai_assess", lambda e, f: {
        "verdict": "suspicious", "risk_score": 5, "explanation": "x", "recommended_action": "y"})
    r = an.analyze((SAMPLES / "legit.eml").read_text(encoding="utf-8"))
    assert r.final_score == 3 and r.final_verdict == "safe"
