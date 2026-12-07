"""HTML -> visible text, and URL extraction. Text processing only: nothing is fetched or rendered."""

import re
from html.parser import HTMLParser
from urllib.parse import parse_qs, unquote, urlsplit

from deckard.brands import registered_domain
from deckard.models import ParsedURL

URL_IN_TEXT = re.compile(r"(?:https?://|www\.)[^\s<>\"'()\[\]{}]+", re.IGNORECASE)
MAILTO_IN_TEXT = re.compile(r"mailto:\s*<?\s*([^\s<>\"'()?&,;:]+@[^\s<>\"'()?&,;:]+)", re.IGNORECASE)

# Link-protection and click-tracking wrappers added by mail services: (host pattern, path pattern,
# query parameter that holds the real destination). The destination is read from the URL text
# only; the wrapper is never followed.
REDIRECTORS = [
    (re.compile(r"(www\.)?google\.[a-z.]+"), re.compile(r"/url"), ("q", "url")),
    (re.compile(r"[a-z0-9.-]*safelinks\.protection\.outlook\.com"), re.compile(r"/.*"), ("url",)),
    (re.compile(r"urldefense\.proofpoint\.com"), re.compile(r"/v2/url"), ("u",)),
]
URLDEFENSE_V3 = re.compile(r"https?://urldefense\.com/v3/__(.+?)__;", re.IGNORECASE)
MAX_UNWRAP = 3  # a wrapper inside a wrapper is possible; a deeper chain is not followed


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


def unwrap_redirect(url: str) -> str | None:
    """Destination hidden inside a known redirect wrapper, or None if url is not one."""
    m = URLDEFENSE_V3.match(url)
    if m:
        return m.group(1)
    full = url if "://" in url else "http://" + url
    try:
        parts = urlsplit(full)
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    for host_re, path_re, params in REDIRECTORS:
        if host_re.fullmatch(host) and path_re.fullmatch(parts.path or "/"):
            query = parse_qs(parts.query)
            for name in params:
                target = (query.get(name) or [""])[0].strip()
                if name == "u" and "proofpoint" in host:  # v2 encodes '/' as '_' and '%' as '-'
                    target = unquote(target.replace("-", "%").replace("_", "/"))
                if re.match(r"(https?://|www\.)", target, re.IGNORECASE):
                    return target
    return None


def final_destination(url: str) -> str | None:
    """Innermost destination of a (possibly nested) redirect wrapper, or None if not wrapped."""
    found = None
    for _ in range(MAX_UNWRAP):
        inner = unwrap_redirect(found or url)
        if not inner:
            break
        found = inner
    return found


def make_url(raw: str, display: str | None) -> ParsedURL:
    url = raw if "://" in raw else "http://" + raw  # "www.x.com" has no scheme
    try:
        host = urlsplit(url).hostname
    except ValueError:
        host = None
    if host:
        host = host.rstrip(".").lower()
    return ParsedURL(raw_url=raw, display_text=display, hostname=host, registered_domain=registered_domain(host))


def _with_destination(raw: str, display: str | None) -> list[ParsedURL]:
    """The URL itself, plus its real destination if it is a redirect wrapper.

    The display text belongs to the destination: the wrapper is usually added by the mail
    service, not by the sender. A display text that is itself a wrapper is unwrapped too, so
    the rewritten copy of the same link is not reported as a mismatch.
    """
    target = final_destination(raw)
    if not target:
        return [make_url(raw, display)]
    if display:
        display = final_destination(display) or display
    return [make_url(raw, None), make_url(target, display)]


def collect_urls(texts: list[str], anchors: list[tuple[str, str]], html_text: str | None) -> list[ParsedURL]:
    urls, seen = [], set()
    for href, display in anchors:
        if re.match(r"(https?://|www\.)", href, re.IGNORECASE):
            seen.add(href)
            for u in _with_destination(href, display or None):
                seen.add(u.raw_url)
                urls.append(u)
    for text in texts + [html_text or ""]:
        for raw in URL_IN_TEXT.findall(text):
            raw = raw.rstrip(".,;:!?")
            if raw in seen:
                continue
            for u in _with_destination(raw, None):
                if u.raw_url not in seen:
                    seen.add(u.raw_url)
                    urls.append(u)
    return urls


def collect_mailto(texts: list[str], anchors: list[tuple[str, str]]) -> list[str]:
    """Addresses of mailto: links (anchors and written-out "mailto:x@y"), lowercase, unique, in order."""
    found = []
    for href, _ in anchors:
        if href.lower().startswith("mailto:"):
            found.extend(MAILTO_IN_TEXT.findall(href))
    for text in texts:
        found.extend(MAILTO_IN_TEXT.findall(text or ""))
    unique = []
    for address in (a.strip().lower() for a in found):
        if address not in unique:
            unique.append(address)
    return unique
