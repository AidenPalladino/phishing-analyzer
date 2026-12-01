# 🎣 Phishing Email Analyzer

A phishing triage tool that combines **rule-based detection** with a **local AI second opinion**. Paste or upload a suspicious email and get a verdict, a risk score, the specific red flags, and a plain-English explanation, the way a SOC analyst would triage a reported email.

The AI runs **entirely on your machine** through [Ollama](https://ollama.com), so no email content is sent to an outside service, and it costs nothing to run.

**Subtle phish caught:** the link text shows the company portal, but the link actually goes to a lookalike domain.

![Subtle phishing email flagged as phishing](docs/screenshot.png)

## What it checks

| Category | Examples of what gets flagged |
|---|---|
| **Headers** | Reply-To or Return-Path pointing to a different domain · SPF/DKIM/DMARC failures · display name claiming a brand the address doesn't belong to · lookalike sender domains (`harb0rline` vs `harborline`) · domains that imitate the recipient's own organization |
| **Links** | Link text that shows one URL but goes to another · raw IP-address links · URL shorteners · punycode domains · `@` tricks · unencrypted `http` |
| **Attachments** | Risky file types (`.exe`, `.js`, `.html`, macro Office files) · double extensions (`invoice.pdf.exe`) |
| **Language** | Urgency and pressure phrases · requests for passwords, card numbers, or other sensitive data |

## How it works

```
raw email ──► parser ──► rule-based checks ──► local AI (Ollama) ──► combined verdict
                         (score 0–10)          (verdict + reasoning)
```

1. **Parse.** Python's `email` library splits out headers, plain-text and HTML bodies, links (with their visible text), and attachment names.
2. **Rule checks.** Each finding becomes a flag with a severity (high, medium, low), and the flags add up to a 0–10 rule score.
3. **Local AI.** The email and the flags go to a local model, which returns structured JSON: verdict, risk score, explanation, and recommended action.
4. **Combine.** The final score averages the rule score and the AI's score, and the verdict comes from that combined score (1–3 safe, 4–6 suspicious, 7–10 phishing). As a guardrail, 2 or more high-severity flags keep an email at least "suspicious." If Ollama isn't running, the tool falls back to the rule-based verdict.

**Why both?** In testing, the small local model sometimes missed things, like calling a mismatched link "correct," or was too cautious about a legit bank email. The rule checks catch hard evidence the AI misses, and the AI adds context the rules can't, so neither is trusted alone. I also added a check that keeps the AI's risk score consistent with its own verdict, since the model sometimes contradicted itself.

## Safety by design

- **Never opens links or attachments.** It's text analysis only. No URL is fetched and no attachment is decoded or run.
- **Defanged output.** The web UI shows URLs and addresses as `hxxps://example[.]com` so nothing is clickable.
- **Local AI.** Email content never leaves the machine.

## Run it

**Requirements:** Python 3.10+ and [Ollama](https://ollama.com).

```bash
# 1. Get the local model
ollama pull llama3.2

# 2. Install Python dependencies
pip install -r requirements.txt

# 3a. Command line
python analyzer.py samples/subtle_phish.eml
python analyzer.py samples/legit.eml --no-ai     # rule checks only

# 3b. Web app
streamlit run app.py
```

To use a different model: `OLLAMA_MODEL=qwen2.5:7b streamlit run app.py`

**To analyze a real email:** in Gmail, open the message, click **⋮ → Show original**, copy everything, and paste it into the app.

## Sample emails

The `samples/` folder has three fake emails. They use reserved `.test` domains and documentation-only IP addresses, so they point to nothing real.

| File | Expected result |
|---|---|
| `obvious_phish.eml` | Phishing: lookalike domain, IP link, `.pdf.exe` attachment, credential request |
| `subtle_phish.eml` | Phishing: looks like an internal IT notice, but the link text hides a different domain |
| `legit.eml` | Safe: sender, links, and authentication all line up |

**Legit email passes:** no rule flags, so it stays safe even though the small local model was overly cautious on its own.

![Legit email marked likely safe](docs/legit.png)

## Tests

```bash
python -m pytest
```

## Limitations and next steps

- Rule checks are heuristics. A well-crafted phish from a clean, aged domain can score low, which is why the AI and a human are part of the loop.
- Lookalike detection catches number swaps and organization-name reuse, but not every homoglyph trick.
- **Next:** check URLs against free threat-intel feeds (URLhaus), add attachment hash lookups, and support bulk triage of an exported mailbox.

## Tech

Python · `email` stdlib · Streamlit · Ollama (Llama 3.2) · pytest
