"""URL rules. URLs are inspected as text only: never resolved, opened or followed.

A link behind a known redirect wrapper (Gmail, Outlook Safe Links, Proofpoint) is listed twice by
the parser, as the wrapper and as its destination, so every rule here sees the real destination.
URL-008 reads mailto: links, which are contacts rather than web addresses.
"""

import re

from deckard.analyzers import ev
from deckard.brands import approved_for, decode_idna, find_brand, is_ip_host, registered_domain, skeleton_brand, typosquat_of
from deckard.data_files import config, load
from deckard.models import AnalyzerName, ParsedEmail, Rule, RuleResult, Severity, matched, not_applicable, not_matched, undetermined

ANALYZER = AnalyzerName.URL

# Display text that itself looks like an address: "paypal.com", "https://x.y/z", "www.bank.com".
ADDRESS_LIKE = re.compile(r"^(https?://)?(www\.)?[a-z0-9-]+(\.[a-z0-9-]+)+(/\S*)?$", re.IGNORECASE)


def _urls(email: ParsedEmail):
    """(urls, None) or (None, RuleResult) when the rule cannot or need not run."""
    if email.urls is None:
        return None, undetermined(email.unavailable.get("urls", "URLs unavailable"))
    if not email.urls:
        return None, not_applicable("no URLs found")
    return email.urls, None


def malicious_url(email: ParsedEmail) -> RuleResult:
    urls, early = _urls(email)
    if early:
        return early
    data = load("malicious_urls")
    bad_domains, bad_urls = set(data["domains"]), {u.lower().rstrip("/") for u in data["urls"]}
    hits = []
    for u in urls:
        if u.raw_url.lower().rstrip("/") in bad_urls:
            hits.append(ev("url", u.raw_url, "URL is in the local malicious URL list"))
        elif u.hostname in bad_domains or u.registered_domain in bad_domains:
            hits.append(ev("url", u.raw_url, "domain is in the local malicious domain list"))
    return matched(*hits) if hits else not_matched()


def link_text_mismatch(email: ParsedEmail) -> RuleResult:
    urls, early = _urls(email)
    if early:
        return early
    with_text = [u for u in urls if u.display_text]
    if not with_text:
        return not_applicable("no links with display text")
    hits = []
    for u in with_text:
        text = u.display_text.strip()
        if not ADDRESS_LIKE.match(text):
            continue  # "click here" is not an address
        shown_host = re.sub(r"^(https?://)", "", text, flags=re.IGNORECASE).split("/")[0].lower()
        shown = registered_domain(shown_host)
        if shown and shown != u.registered_domain:
            hits.append(ev("url", f"{text} -> {u.raw_url}", f"text shows {shown}, link goes to {u.registered_domain or u.hostname}"))
    return matched(*hits) if hits else not_matched()


def lookalike_domain(email: ParsedEmail) -> RuleResult:
    urls, early = _urls(email)
    if early:
        return early
    hits = []
    for u in urls:
        if not u.registered_domain:
            continue
        near = typosquat_of(u.registered_domain)
        if near:
            hits.append(ev("hostname", u.hostname, f"close to brand domain {near[0]} (edit distance {near[1]})"))
            continue
        revealed = skeleton_brand(decode_idna(u.registered_domain))
        if revealed:
            hits.append(ev("hostname", u.hostname, f"normalizes to brand '{revealed[0]}' ({revealed[1]})"))
    return matched(*hits) if hits else not_matched()


def excessive_domains(email: ParsedEmail) -> RuleResult:
    urls, early = _urls(email)
    if early:
        return early
    domains = sorted({u.registered_domain or u.hostname for u in urls if u.hostname})
    limit = config()["url_excessive_domains"]
    if len(domains) >= limit:
        return matched(ev("urls", ", ".join(domains), f"{len(domains)} unique registered domains (limit {limit})"))
    return not_matched()


def bare_ip(email: ParsedEmail) -> RuleResult:
    urls, early = _urls(email)
    if early:
        return early
    hits = [ev("url", u.raw_url, "host is an IP address") for u in urls if u.hostname and is_ip_host(u.hostname)]
    return matched(*hits) if hits else not_matched()


def punycode(email: ParsedEmail) -> RuleResult:
    urls, early = _urls(email)
    if early:
        return early
    hits = [
        ev("hostname", u.hostname, f"punycode label, decodes to {decode_idna(u.hostname)}")
        for u in urls
        if u.hostname and any(label.startswith("xn--") for label in u.hostname.split("."))
    ]
    return matched(*hits) if hits else not_matched()


def url_shortener(email: ParsedEmail) -> RuleResult:
    urls, early = _urls(email)
    if early:
        return early
    shorteners = set(load("shorteners")["domains"])
    hits = [ev("url", u.raw_url, "URL shortener hides the destination") for u in urls if u.registered_domain in shorteners]
    return matched(*hits) if hits else not_matched()


def claimed_brand(email: ParsedEmail) -> tuple[str, str, str] | None:
    """(brand, field, text) for the first brand named by a sender display name or a subject,
    the forwarded original included."""
    places = []
    if email.sender:
        places.append(("sender.display_name", email.sender.display_name))
    if email.content:
        places.append(("subject", email.content.subject))
    if email.forwarded:
        if email.forwarded.sender:
            places.append(("forwarded.display_name", email.forwarded.sender.display_name))
        places.append(("forwarded.subject", email.forwarded.subject))
    for field, text in places:
        brand = find_brand(text)
        if brand:
            return brand, field, text
    return None


def webmail_contact(email: ParsedEmail) -> RuleResult:
    """A message in a brand's name whose mailto: link goes to a personal webmail box."""
    addresses = email.mailto_addresses
    if addresses is None:
        return undetermined(email.unavailable.get("mailto", "mailto links unavailable"))
    if not addresses:
        return not_applicable("no mailto links")
    claim = claimed_brand(email)
    if not claim:
        return not_matched()  # a personal contact address alone is normal
    brand, field, text = claim
    webmail = set(load("webmail")["domains"])
    hits = []
    for address in addresses:
        reg = registered_domain(address.rsplit("@", 1)[-1])
        if reg in webmail and not approved_for(brand, reg):
            hits.append(ev("mailto", address, f"{field} names '{brand}' ({text}), but the contact is a personal {reg} mailbox"))
    return matched(*hits) if hits else not_matched()


RULES = [
    Rule("URL-001", "Malicious URL", Severity.CRITICAL, "URL or domain is in the local malicious list.", malicious_url),
    Rule("URL-002", "Link Text Mismatch", Severity.HIGH, "Link text shows one address but points to another.", link_text_mismatch),
    Rule("URL-003", "Lookalike Domain", Severity.HIGH, "Link domain imitates a known brand domain.", lookalike_domain),
    Rule("URL-004", "Excessive Domains", Severity.LOW, "Unusually many different registered domains in links.", excessive_domains),
    Rule("URL-005", "Bare IP Address", Severity.MEDIUM, "Link host is an IP address instead of a name.", bare_ip),
    Rule("URL-006", "Punycode", Severity.LOW, "Link host uses punycode (xn--), which can hide lookalike characters.", punycode),
    Rule("URL-007", "URL Shortener", Severity.LOW, "Link uses a URL shortener that hides the destination.", url_shortener),
    Rule("URL-008", "Webmail Contact Link", Severity.HIGH, "A message in a brand's name asks you to write to a personal webmail address.", webmail_contact),
]
