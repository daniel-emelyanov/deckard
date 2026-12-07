"""HTML -> visible text, and URL extraction. Text processing only: nothing is fetched or rendered."""

import re
from html.parser import HTMLParser
from urllib.parse import urlsplit

from deckard.brands import registered_domain
from deckard.models import ParsedURL

URL_IN_TEXT = re.compile(r"(?:https?://|www\.)[^\s<>\"'()\[\]{}]+", re.IGNORECASE)

class _HTMLText(HTMLParser):
    """Collects visible text and <a href> anchors. Nothing is fetched or rendered."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text: list[str] = []
        self.anchors: list[tuple[str, str]] = []
        self._skip = 0
        self._href: str | None = None
        self._anchor_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a":
            self._href = dict(attrs).get("href")
            self._anchor_text = []
        elif tag in ("br", "p", "div", "tr", "li"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "a" and self._href is not None:
            self.anchors.append((self._href.strip(), " ".join("".join(self._anchor_text).split())))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._href is not None:
            self._anchor_text.append(data)


def html_to_text(html: str) -> tuple[str, list[tuple[str, str]]]:
    parser = _HTMLText()
    parser.feed(html)
    parser.close()
    return "".join(parser.text), parser.anchors


def make_url(raw: str, display: str | None) -> ParsedURL:
    url = raw if "://" in raw else "http://" + raw  # "www.x.com" has no scheme
    try:
        host = urlsplit(url).hostname
    except ValueError:
        host = None
    if host:
        host = host.rstrip(".").lower()
    return ParsedURL(raw_url=raw, display_text=display, hostname=host, registered_domain=registered_domain(host))


def collect_urls(texts: list[str], anchors: list[tuple[str, str]], html_text: str | None) -> list[ParsedURL]:
    urls, seen = [], set()
    for href, display in anchors:
        if re.match(r"(https?://|www\.)", href, re.IGNORECASE):
            urls.append(make_url(href, display or None))
            seen.add(href)
    for text in texts + [html_text or ""]:
        for raw in URL_IN_TEXT.findall(text):
            raw = raw.rstrip(".,;:!?")
            if raw not in seen:
                seen.add(raw)
                urls.append(make_url(raw, None))
    return urls
