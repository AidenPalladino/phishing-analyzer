"""Streamlit web UI.  Run with:  streamlit run app.py"""

import re
from pathlib import Path

import streamlit as st

from phishing_analyzer import analyze
from phishing_analyzer.ai import OLLAMA_MODEL

st.set_page_config(page_title="Phishing Email Analyzer", page_icon="🎣", layout="centered")

COLORS = {"phishing": "#d93025", "suspicious": "#f29900", "safe": "#188038"}
LABELS = {"phishing": "PHISHING", "suspicious": "SUSPICIOUS", "safe": "LIKELY SAFE"}
SEV_ICON = {"high": "🔴", "medium": "🟠", "low": "🟡"}
SAMPLES = Path(__file__).parent / "samples"


def defang(text: str) -> str:
    """Make URLs and addresses unclickable, the way SOC analysts share IOCs."""
    text = re.sub(r"http(s?)://", r"hxxp\1://", text, flags=re.I)
    text = re.sub(r"(?<=[\w-])\.(?=[a-z0-9-]+)", "[.]", text, flags=re.I)
    return text.replace("@", "[@]")

st.title("🎣 Phishing Email Analyzer")
st.caption(f"Rule-based checks + a local AI second opinion ({OLLAMA_MODEL} via Ollama). "
           "Nothing leaves your machine, and no links or attachments are ever opened.")

source = st.radio("Email source", ["Paste raw email", "Upload .eml file", "Try a sample"], horizontal=True)
raw = ""
if source == "Paste raw email":
    raw = st.text_area("Paste the full raw email (headers + body)", height=220,
                       help="In Gmail: open the email, click ⋮ → 'Show original', then copy everything.")
elif source == "Upload .eml file":
    up = st.file_uploader("Upload an .eml or .txt file", type=["eml", "txt"])
    if up:
        raw = up.read().decode("utf-8", errors="replace")
else:
    samples = sorted(p.name for p in SAMPLES.glob("*.eml"))
    choice = st.selectbox("Sample email", samples)
    raw = (SAMPLES / choice).read_text(encoding="utf-8")
    with st.expander("View raw sample"):
        st.code(raw, language="text")

use_ai = st.toggle("Use local AI", value=True)

if st.button("Analyze", type="primary", disabled=not raw.strip()):
    with st.spinner("Analyzing..."):
        r = analyze(raw, use_ai=use_ai)

    color = COLORS[r.final_verdict]
    st.markdown(
        f"<div style='padding:16px;border-radius:10px;background:{color};color:white;text-align:center;'>"
        f"<div style='font-size:28px;font-weight:700'>{LABELS[r.final_verdict]}</div>"
        f"<div style='font-size:16px'>Risk score {r.final_score}/10</div></div>",
        unsafe_allow_html=True,
    )
    for note in r.notes:
        st.caption(f"ℹ️ {note}")

    e = r.email
    st.markdown(f"**Subject:** {e.subject}  \n**From:** {e.from_name} `{defang(e.from_addr)}`")

    st.subheader("🤖 AI assessment")
    if r.ai:
        c1, c2 = st.columns(2)
        c1.metric("AI verdict", LABELS[r.ai["verdict"]])
        c2.metric("AI risk", f"{r.ai['risk_score']}/10")
        st.write(r.ai["explanation"])
        st.info(f"**Recommended action:** {r.ai['recommended_action']}")
    else:
        st.warning(r.ai_error or "AI step turned off.")

    st.subheader(f"🚩 Rule-based flags ({len(r.flags)}) · score {r.rule_score}/10")
    if not r.flags:
        st.success("No red flags found by the rule checks.")
    for category in ["Header", "Link", "Attachment", "Language"]:
        group = [f for f in r.flags if f.category == category]
        if group:
            st.markdown(f"**{category}**")
            for f in group:
                st.text(f"{SEV_ICON[f.severity]} {defang(f.message)}")

    st.caption("URLs and addresses are defanged (hxxp, [.]) so nothing here is clickable.")
    with st.expander(f"Links found ({len(e.links)}) and attachments ({len(e.attachments)})"):
        for link in e.links:
            st.code(f"{defang(link.text) or '(bare URL)'}  →  {defang(link.url)}", language="text")
        for a in e.attachments:
            st.code(f"📎 {a}", language="text")
