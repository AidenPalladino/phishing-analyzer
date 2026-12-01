"""Command-line entry point.

Usage:
    python analyzer.py samples/subtle_phish.eml
    python analyzer.py samples/legit.eml --no-ai
"""

import argparse
import sys
from pathlib import Path

from phishing_analyzer import analyze

ICONS = {"high": "[HIGH]", "medium": "[MED] ", "low": "[LOW] "}
VERDICT_LABEL = {"phishing": "PHISHING", "suspicious": "SUSPICIOUS", "safe": "LIKELY SAFE"}


def main() -> int:
    ap = argparse.ArgumentParser(description="Triage a suspicious email (.eml or .txt).")
    ap.add_argument("file", help="path to the raw email file")
    ap.add_argument("--no-ai", action="store_true", help="skip the local AI step")
    args = ap.parse_args()

    path = Path(args.file)
    if not path.is_file():
        print(f"File not found: {path}")
        return 1

    r = analyze(path.read_text(encoding="utf-8", errors="replace"), use_ai=not args.no_ai)
    e = r.email

    print("=" * 64)
    print(f"Subject: {e.subject}")
    print(f"From:    {e.from_name} <{e.from_addr}>")
    print("=" * 64)

    print(f"\nRule-based flags ({len(r.flags)}), rule score {r.rule_score}/10:")
    for f in r.flags or []:
        print(f"  {ICONS[f.severity]} {f.category}: {f.message}")
    if not r.flags:
        print("  none found")

    print("\nAI assessment:")
    if r.ai:
        print(f"  Verdict: {r.ai['verdict']}  (risk {r.ai['risk_score']}/10)")
        print(f"  Why:     {r.ai['explanation']}")
        print(f"  Action:  {r.ai['recommended_action']}")
    else:
        print(f"  skipped: {r.ai_error or 'disabled with --no-ai'}")

    print("\n" + "-" * 64)
    print(f"FINAL VERDICT: {VERDICT_LABEL[r.final_verdict]}  (risk {r.final_score}/10)")
    for note in r.notes:
        print(f"  note: {note}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
