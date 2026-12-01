"""Parse a raw email (.eml text) into the pieces the checks need."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from html.parser import HTMLParser


@dataclass
class Link:
    url: str
    text: str = ""  # visible anchor text, if the link came from HTML


@dataclass
class ParsedEmail:
    subject: str = ""
    from_name: str = ""
    from_addr: str = ""
    to_addr: str = ""
    reply_to: str = ""
    return_path: str = ""
    auth_results: str = ""
    body_text: str = ""
    links: list[Link] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)


URL_RE = re.compile(r"""https?://[^\s"'<>)\]]+""", re.IGNORECASE)


class _LinkCollector(HTMLParser):
    """Collects <a href> links with their visible text, plus plain page text."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[Link] = []
        self.text_parts: list[str] = []
        self._href: str | None = None
        self._anchor: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._anchor = []

    def handle_endtag(self, tag):
        if tag == "a" and self._href:
            self.links.append(Link(self._href.strip(), "".join(self._anchor).strip()))
            self._href = None

    def handle_data(self, data):
        self.text_parts.append(data)
        if self._href is not None:
            self._anchor.append(data)


def parse_email(raw: str) -> ParsedEmail:
    msg = Parser(policy=policy.default).parsestr(raw)
    out = ParsedEmail()

    out.subject = str(msg.get("Subject", "") or "")
    name, addr = parseaddr(str(msg.get("From", "") or ""))
    out.from_name, out.from_addr = name, addr.lower()
    out.to_addr = parseaddr(str(msg.get("To", "") or ""))[1].lower()
    out.reply_to = parseaddr(str(msg.get("Reply-To", "") or ""))[1].lower()
    out.return_path = parseaddr(str(msg.get("Return-Path", "") or ""))[1].lower()
    out.auth_results = " ".join(str(v) for v in msg.get_all("Authentication-Results", []) or [])

    text_chunks: list[str] = []
    html_links: list[Link] = []

    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if filename or part.get_content_disposition() == "attachment":
            out.attachments.append(filename or "(unnamed attachment)")
            continue  # never open or decode attachments
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except Exception:  # malformed parts: skip rather than crash
            continue
        if not isinstance(content, str):
            continue
        if ctype == "text/html":
            collector = _LinkCollector()
            collector.feed(content)
            html_links.extend(collector.links)
            text_chunks.append(" ".join(collector.text_parts))
        elif ctype.startswith("text/"):
            text_chunks.append(content)

    out.body_text = "\n".join(text_chunks).strip()

    # Links: HTML anchors (with their text) first, then any bare URLs in the text.
    seen = set()
    for link in html_links:
        if link.url.lower().startswith(("http://", "https://")) and link.url not in seen:
            out.links.append(link)
            seen.add(link.url)
    for url in URL_RE.findall(out.body_text):
        url = url.rstrip(".,;:!")
        if url not in seen:
            out.links.append(Link(url))
            seen.add(url)
    return out
