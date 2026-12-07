"""File bytes -> ParsedEmail.

Uses only the standard library email package. Attachments are described by metadata only;
their bytes are never decoded, saved or executed. URLs are extracted as text, never opened.
"""

import email.errors
import re
from datetime import datetime, timezone
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime

from deckard.data_files import config
from deckard.links import collect_mailto, collect_urls, html_to_text
from deckard.models import (
    ParsedAttachment,
    ParsedAuthentication,
    ParsedContent,
    ParsedEmail,
    ParsedForward,
    ParsedHeaders,
    ParsedSender,
)

KNOWN_HEADERS = {
    "from", "to", "cc", "subject", "date", "received", "message-id", "return-path",
    "mime-version", "content-type", "reply-to", "authentication-results", "delivered-to",
}
HEADER_LINE = re.compile(r"^[!-9;-~]+:")  # field name = printable ASCII except ':'

# Lines that start a forwarded or quoted original in the body (Gmail, Outlook, Apple Mail; English
# and Hebrew Gmail). The header block of the original follows.
FORWARD_MARKER = re.compile(
    r"^[ \t>]*(?:-{3,}\s*(?:Forwarded message|Original Message|הודעה שהועברה|הודעה מקורית)\s*-{3,}"
    r"|Begin forwarded message:|_{10,})[ \t\r]*$",
    re.IGNORECASE | re.MULTILINE,
)
FORWARD_FROM = re.compile(r"^[ \t>*]*(?:From|מאת)[ \t*]*:[ \t]*(.+)$", re.IGNORECASE)
FORWARD_SUBJECT = re.compile(r"^[ \t>*]*(?:Subject|נושא)[ \t*]*:[ \t]*(.+)$", re.IGNORECASE)
FORWARD_HEADER = re.compile(r"^[ \t>*]*[^\s:]{1,20}( [^\s:]{1,20})?[ \t*]*:")  # "From:", "Reply-To:", "*Sent:*", "מאת:"
FORWARD_HEADER_LINES = 12  # a header block longer than this is not a forward header
EMAIL_ADDRESS = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")

MIME_DEFECTS = (
    email.errors.NoBoundaryInMultipartDefect,
    email.errors.StartBoundaryNotFoundDefect,
    email.errors.CloseBoundaryNotFoundDefect,
    email.errors.MultipartInvariantViolationDefect,
    email.errors.InvalidMultipartContentTransferEncodingDefect,
)
HEADER_SYNTAX_DEFECTS = (
    email.errors.HeaderDefect,
    email.errors.FirstHeaderLineIsContinuationDefect,
    email.errors.MissingHeaderBodySeparatorDefect,
    email.errors.MisplacedEnvelopeHeaderDefect,
)
# Legacy syntax that RFC 5322 still allows parsers to accept.
ALLOWED_LEGACY = (email.errors.ObsoleteHeaderDefect, email.errors.NonASCIILocalPartDefect)


def decode_text(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")  # never fails: every byte maps to a character


def looks_like_message(text: str) -> bool:
    """True if the file starts with an RFC 5322 header block containing a known header."""
    lines = text.lstrip("\r\n").splitlines()
    if lines and lines[0].startswith("From "):  # mbox separator line
        lines = lines[1:]
    if not lines or not HEADER_LINE.match(lines[0]):
        return False
    for line in lines:
        if not line.strip():
            break
        name = line.split(":", 1)[0].strip().lower()
        if name in KNOWN_HEADERS:
            return True
    return False


def parse_email(data: bytes) -> ParsedEmail:
    text = decode_text(data)
    if looks_like_message(text):
        return _parse_message(data)
    return _parse_plain_text(text)


# ---------------------------------------------------------------- plain text


def _parse_plain_text(text: str) -> ParsedEmail:
    reason = "plain text input has no email headers"
    is_html = re.search(r"<\s*(html|body|a\s)", text, re.IGNORECASE) is not None
    if is_html:
        html_text, anchors = html_to_text(text)
        content = ParsedContent(subject=None, body_text=None, body_html_text=html_text)
        urls = collect_urls([], anchors, html_text)
    else:
        content = ParsedContent(subject=None, body_text=text, body_html_text=None)
        urls = collect_urls([text], [], None)
        anchors = []
    return ParsedEmail(
        sender=None,
        authentication=None,
        headers=None,
        content=content,
        urls=urls,
        attachments=[],
        unavailable={"sender": reason, "authentication": reason, "headers": reason},
        mailto_addresses=contact_addresses(content, anchors, []),
        forwarded=inline_forward(content),
    )


# ---------------------------------------------------------------- full message


def _parse_message(data: bytes) -> ParsedEmail:
    msg = BytesParser(policy=policy.default).parsebytes(data)
    result = ParsedEmail(None, None, None, None, None, None)
    anchors: list[tuple[str, str]] = []

    # Each section is extracted on its own: one broken section must not hide the others.
    # The error text holds only the exception type, never email content.
    steps = [
        ("headers", lambda: _headers(msg)),
        ("sender", lambda: _sender(msg)),
        ("authentication", lambda: _authentication(msg)),
        ("content", lambda: _content(msg)),
        ("attachments", lambda: _attachments(msg)),
    ]
    for section, extract in steps:
        try:
            value = extract()
        except Exception as exc:  # hostile input can break the stdlib parser in many ways
            result.unavailable[section] = f"extraction failed: {type(exc).__name__}"
            continue
        if isinstance(value, str):  # an extractor returns a str to explain why data is missing
            result.unavailable[section] = value
        elif section == "content":
            result.content, anchors = value
        else:
            setattr(result, section, value)

    if result.content is not None:
        try:
            texts = [result.content.body_text or "", result.content.subject or ""]
            result.urls = collect_urls(texts, anchors, result.content.body_html_text)
        except Exception as exc:
            result.unavailable["urls"] = f"extraction failed: {type(exc).__name__}"
        try:
            own = [str(v) for name in ("From", "To", "Cc", "Delivered-To") for v in msg.get_all(name, [])]
            result.mailto_addresses = contact_addresses(result.content, anchors, own)
        except Exception as exc:
            result.unavailable["mailto"] = f"extraction failed: {type(exc).__name__}"
    else:
        result.unavailable["urls"] = "content unavailable"
        result.unavailable["mailto"] = "content unavailable"
    try:
        result.forwarded = _attached_forward(msg) or (inline_forward(result.content) if result.content else None)
    except Exception:  # a broken forward block only means no forward data; the scan goes on
        result.forwarded = None
    return result


def _attached_forward(msg: EmailMessage) -> ParsedForward | None:
    """The first message/rfc822 part ("forward as attachment"). Its text is already part of the
    content (walk() descends into it); here only its sender and subject are taken."""
    for part in msg.walk():
        if part is msg or part.get_content_type() != "message/rfc822":
            continue
        payload = part.get_payload()
        inner = payload[0] if isinstance(payload, list) and payload else None
        if inner is None:
            continue
        sender = _sender(inner)
        subject = str(inner["Subject"]) if inner["Subject"] is not None else None
        return ParsedForward("attachment", None if isinstance(sender, str) else sender, subject)
    return None


def contact_addresses(content: ParsedContent, anchors: list[tuple[str, str]], header_values: list[str]) -> list[str]:
    """mailto: addresses in the body, minus the message's own parties.

    Mail clients turn the addresses in a header block (From, To, and each forwarded block's
    From/To/Cc) into mailto: links. Those name the people in the conversation, not a contact the
    sender asks you to write to, so they are left out.
    """
    found = collect_mailto([content.body_text or ""], anchors)
    own = {a.lower() for _, a in getaddresses(header_values) if a}
    for text in (content.body_text, content.body_html_text):
        for marker in FORWARD_MARKER.finditer(text or ""):
            block = _forward_block(text, marker.end())
            own.update(m.group(0).lower() for line in block for m in EMAIL_ADDRESS.finditer(line))
    return [a for a in found if a not in own]


def _forward_block(text: str, start: int) -> list[str]:
    """The header lines ("Name: value") right after a forward marker, up to the first blank line."""
    block = []
    for line in text[start:].lstrip("\r\n").splitlines()[:FORWARD_HEADER_LINES]:
        if not line.strip():
            if block:
                break
            continue
        if not FORWARD_HEADER.match(line):
            break
        block.append(line)
    return block


def inline_forward(content: ParsedContent | None) -> ParsedForward | None:
    """The original's From and Subject from the last (innermost) forward block in the body.

    Several forwards nest, so the last marker belongs to the original message. Returns None when
    there is no marker or no From line right after it.
    """
    if content is None:
        return None
    for text in (content.body_text, content.body_html_text):
        if not text:
            continue
        markers = list(FORWARD_MARKER.finditer(text))
        if not markers:
            continue
        from_value = subject = None
        for line in _forward_block(text, markers[-1].end()):
            m = FORWARD_FROM.match(line)
            if m and from_value is None:
                from_value = m.group(1).replace("*", "").strip()
            m = FORWARD_SUBJECT.match(line)
            if m and subject is None:
                subject = m.group(1).strip()
        if from_value:
            return ParsedForward("inline", sender_from_values([from_value], []), subject)
    return None


def _headers(msg: EmailMessage) -> ParsedHeaders:
    raw = [(name, str(value)) for name, value in msg.raw_items()]
    date_raw = _raw(msg, "Date")
    received = [value for name, value in raw if name.lower() == "received"]

    parsing, mime = [], []
    for defect in msg.defects:
        _classify_defect(defect, parsing, mime)
    for name, _ in raw:
        try:
            header = msg[name]
            for defect in getattr(header, "defects", ()):
                _classify_defect(defect, parsing, mime, name)
        except Exception as exc:
            parsing.append(f"{name}: {type(exc).__name__}")
    for part in msg.walk():
        if part is not msg:
            for defect in part.defects:
                _classify_defect(defect, [], mime)

    return ParsedHeaders(
        raw_headers=raw,
        message_id=_raw(msg, "Message-ID"),
        message_date=_parse_date(date_raw),
        message_date_raw=date_raw,
        received_headers=received,
        received_at=received_timestamp(received[0]) if received else None,
        mime_version=_raw(msg, "MIME-Version"),
        content_type=_raw(msg, "Content-Type"),
        parsing_defects=parsing,
        mime_defects=mime,
    )


def _classify_defect(defect, parsing: list, mime: list, header: str | None = None) -> None:
    label = type(defect).__name__ + (f" in {header}" if header else "")
    if isinstance(defect, MIME_DEFECTS):
        mime.append(label)
    elif isinstance(defect, ALLOWED_LEGACY):
        return
    elif isinstance(defect, HEADER_SYNTAX_DEFECTS):
        parsing.append(label)


def _raw(msg: EmailMessage, name: str) -> str | None:
    """Raw (undecoded) value of the first header with this name, or None if absent."""
    for key, value in msg.raw_items():
        if key.lower() == name.lower():
            return str(value).strip()
    return None


def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def received_timestamp(received: str) -> datetime | None:
    """A Received header ends with '; <date>'."""
    if ";" not in received:
        return None
    return _parse_date(received.rsplit(";", 1)[1].strip())


def _sender(msg: EmailMessage) -> ParsedSender | str:
    from_values = msg.get_all("From")
    if not from_values:
        return "no From header"
    return sender_from_values([str(v) for v in from_values], [str(v) for v in msg.get_all("Reply-To", [])])


def sender_from_values(from_values: list[str], reply_to_values: list[str]) -> ParsedSender:
    """From / Reply-To header values -> ParsedSender. Shared by the MIME path and the Gmail fields path."""
    # Several mailboxes or several From headers: the first parseable mailbox is used.
    display, address = "", None
    for value in from_values:
        pairs = getaddresses([value])
        with_address = [(n, a) for n, a in pairs if a and "@" in a]
        if not with_address:
            continue
        display, address = with_address[0]
        if len(pairs) > 1 and len(with_address) == 1 and value.count("<") == 1:
            # '"Microsoft account team", _ <a@b.example>': an unquoted comma splits one display
            # name into several "mailboxes". Keep the whole text before '<' as the display name.
            display = value.split("<", 1)[0].replace('"', "").strip(" ,")
        break
    if address is None:
        display = from_values[0].split("<")[0].strip().strip('"')
        domain = None
    else:
        domain = address.rsplit("@", 1)[1].strip("[]. ").lower() or None
    reply_to = [a for _, a in getaddresses(reply_to_values) if a]
    return ParsedSender(display_name=display or None, address=address, domain=domain, reply_to_addresses=reply_to)


def _authentication(msg: EmailMessage) -> ParsedAuthentication | str:
    """Use only the topmost Authentication-Results header, and only from a trusted server.

    The receiving server prepends its header, so the topmost one is the last hop's verdict.
    Headers further down may have been written by the sender and are ignored.
    """
    headers = msg.get_all("Authentication-Results")
    if not headers:
        return "no Authentication-Results header"
    value = re.sub(r"\([^)]*\)", "", str(headers[0]))  # drop comments
    parts = [p.strip() for p in value.split(";")]
    authserv_id = parts[0].split()[0].lower() if parts[0].split() else ""
    if authserv_id not in config()["trusted_authserv_ids"]:
        return f"topmost Authentication-Results is not from a trusted server ({authserv_id or 'none'})"
    results: dict[str, list[str]] = {"spf": [], "dkim": [], "dmarc": []}
    for part in parts[1:]:
        m = re.match(r"(spf|dkim|dmarc)\s*=\s*([a-z]+)", part, re.IGNORECASE)
        if m:
            results[m.group(1).lower()].append(m.group(2).lower())
    return ParsedAuthentication(authserv_id, results["spf"], results["dkim"], results["dmarc"])


def _is_attachment(part) -> bool:
    return part.get_content_disposition() == "attachment" or part.get_filename() is not None


def _content(msg: EmailMessage):
    subject = str(msg["Subject"]) if msg["Subject"] is not None else None
    plain, html = [], []
    for part in msg.walk():
        if part.is_multipart() or _is_attachment(part):
            continue
        ctype = part.get_content_type()
        if ctype == "text/plain":
            plain.append(_part_text(part))
        elif ctype == "text/html":
            html.append(_part_text(part))
    anchors = []
    html_text = None
    if html:
        html_text, anchors = html_to_text("\n".join(html))
    body_text = "\n".join(plain) if plain else None
    return ParsedContent(subject, body_text, html_text), anchors


def _part_text(part) -> str:
    try:
        return part.get_content()
    except (LookupError, ValueError, AssertionError):  # unknown charset or bad encoding
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", errors="replace")


def _attachments(msg: EmailMessage) -> list[ParsedAttachment]:
    found = []
    for part in msg.walk():
        if part.is_multipart() or not _is_attachment(part):
            continue
        filename = part.get_filename()
        found.append(ParsedAttachment(
            filename=filename,
            extension=file_extension(filename),
            content_type=part.get_content_type(),
            content_disposition=part.get_content_disposition(),
        ))
    return found


def file_extension(filename: str | None) -> str | None:
    if not filename:
        return None
    name = filename.strip().rstrip(". ")
    if "." not in name:
        return None
    return name.rsplit(".", 1)[1].lower().strip()
