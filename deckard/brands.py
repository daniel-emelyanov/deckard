"""Brand data and string-similarity helpers shared by the Sender and URL analyzers.

Everything here is deterministic string work: no DNS, no network.
"""

import ipaddress
import re

from publicsuffixlist import PublicSuffixList

from deckard.data_files import config, load

# The library ships a bundled copy of the Public Suffix List and never downloads at runtime.
_PSL = PublicSuffixList()

# Common "leetspeak" substitutions. "1" is ambiguous (i or l), so both readings are tried.
LEET_MAPS = [
    str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "|": "l", "!": "i"}),
    str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "|": "l", "!": "i"}),
]

# Small table of Cyrillic / Greek letters that look like Latin ones (subset of Unicode confusables).
HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ո": "n", "ԛ": "q", "ԝ": "w",
    "А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h", "О": "o", "Р": "p", "С": "c",
    "Т": "t", "Х": "x", "У": "y",
    "α": "a", "ο": "o", "ρ": "p", "ν": "v", "ι": "i", "κ": "k", "τ": "t", "υ": "u", "ε": "e",
    "Α": "a", "Β": "b", "Ε": "e", "Ι": "i", "Κ": "k", "Μ": "m", "Ν": "n", "Ο": "o", "Ρ": "p", "Τ": "t", "Χ": "x",
})


def brands() -> dict[str, dict]:
    return load("brands")["brands"]


def registered_domain(hostname: str | None) -> str | None:
    """Registered domain via the Public Suffix List (never "last two labels"). None for IPs."""
    if not hostname:
        return None
    host = hostname.strip().strip(".").lower()
    if not host or is_ip_host(host):
        return None
    return _PSL.privatesuffix(host)


def is_ip_host(host: str) -> bool:
    """True for dotted IPv4, IPv6, and the other forms browsers accept for IPv4:
    integer (3232235777), hex (0xC0A80001), octal (030052000401, 010036057340) and
    mixed or shortened dotted forms (0300.0250.1.1, 0x7f.1)."""
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return _inet_aton(host) is not None


IPV4_PART = re.compile(r"0[xX][0-9a-fA-F]*|0[0-7]*|[1-9][0-9]*")


def _inet_aton(host: str) -> int | None:
    """IPv4 address written the way inet_aton() and browsers read it, or None.

    1 to 4 dot-separated parts, each decimal, octal (leading 0) or hex (0x). The last part fills
    the remaining bytes. A host that is only a number is never a real hostname, so it counts.
    """
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(IPV4_PART.fullmatch(p) for p in parts):
        return None
    values = []
    for p in parts:
        if p[:2].lower() == "0x":
            values.append(int(p[2:] or "0", 16))
        elif len(p) > 1 and p.startswith("0"):
            values.append(int(p, 8))
        else:
            values.append(int(p))
    *head, last = values
    if any(v > 255 for v in head) or last >= 256 ** (4 - len(head)):
        return None
    number = last
    for i, v in enumerate(head):
        number += v << (8 * (3 - i))
    return number


def decode_idna(domain: str) -> str:
    """xn--... labels -> Unicode. Labels that fail to decode are kept as they are."""
    labels = []
    for label in domain.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def tokens(text: str) -> list[str]:
    """Lowercase runs of Latin letters, digits and Hebrew letters."""
    return [t for t in re.split(r"[^a-z0-9\u05d0-\u05ea]+", text.lower()) if t]


def find_brand(text: str | None) -> str | None:
    """Brand whose keyword is a whole token of text, or a substring for keywords of 6+ chars ("chase" must not match "purchase")."""
    if not text:
        return None
    toks = tokens(text)
    joined = "".join(toks)
    for name, info in brands().items():
        for kw in info["keywords"]:
            if kw in toks or (len(kw) >= 6 and kw in joined):
                return name
    return None


def approved_for(brand: str, reg_domain: str | None) -> bool:
    return reg_domain is not None and reg_domain in brands()[brand]["domains"]


def approved_for_any(reg_domain: str | None) -> bool:
    return any(approved_for(b, reg_domain) for b in brands())


def leet_variants(text: str) -> list[str]:
    return [text.lower().translate(m) for m in LEET_MAPS]


def homoglyph_skeleton(text: str) -> str:
    return text.translate(HOMOGLYPHS).lower()


def edit_distance(a: str, b: str) -> int:
    """Optimal string alignment distance: insert, delete, substitute, swap adjacent."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def _label(reg_domain: str) -> str:
    """'paypal.co.uk' -> 'paypal' (registered domain minus its public suffix)."""
    suffix = _PSL.publicsuffix(reg_domain) or ""
    return reg_domain[: -len(suffix) - 1] if suffix and reg_domain.endswith("." + suffix) else reg_domain


def typosquat_of(reg_domain: str | None) -> tuple[str, int] | None:
    """Approved brand domain that reg_domain is a near miss of, by edit distance on the label.

    Returns (brand_domain, distance). Distance 0 means same label with another suffix
    (paypal.co instead of paypal.com). Labels shorter than the configured minimum are skipped
    because short names collide by chance.
    """
    if not reg_domain or approved_for_any(reg_domain):
        return None
    cfg = config()
    label = _label(reg_domain)
    for info in brands().values():
        for brand_domain in info["domains"]:
            brand_label = _label(brand_domain)
            if len(brand_label) < cfg["typosquat_min_label_length"]:
                continue
            limit = 2 if len(brand_label) >= cfg["typosquat_long_label_length"] else 1
            dist = edit_distance(label, brand_label)
            if dist <= limit:
                return brand_domain, dist
    return None


def skeleton_brand(text: str) -> tuple[str, str] | None:
    """Brand revealed only after leet/homoglyph normalization. Returns (brand, normalized)."""
    if not text:
        return None
    if find_brand(text):
        return None  # brand is already visible without normalization
    candidates = [homoglyph_skeleton(text)] + leet_variants(homoglyph_skeleton(text))
    for cand in candidates:
        brand = find_brand(cand)
        if brand:
            return brand, cand
    return None
