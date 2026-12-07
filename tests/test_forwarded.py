"""Forwarded phishing, modelled on real samples that were missed before (synthetic addresses only).

Each message is a Gmail forward: the outer sender is an ordinary personal mailbox that passes
authentication, and every link is wrapped in https://www.google.com/url?q=...
"""

from deckard.engine import scan_bytes
from deckard.gmail import parse_fields
from deckard.models import RiskLevel, Verdict
from deckard.parser import parse_email
from tests.conftest import eml

FORWARDER_AUTH = ("Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=dana@gmail.com;"
                  " dkim=pass header.i=@gmail.com; dmarc=pass header.from=gmail.com")


def wrap(url: str) -> str:
    return f"https://www.google.com/url?q={url}&source=gmail&ust=1&sa=E"


def gmail_forward(original_from: str, subject: str, body: str) -> bytes:
    text = (
        "---------- Forwarded message ---------\r\n"
        "From: Dana <dana@gmail.com>\r\n"
        f"Subject: Fwd: {subject}\r\n"
        "To: <dana@gmail.com>\r\n\r\n\r\n"
        "---------- Forwarded message ---------\r\n"
        f"From: {original_from}\r\n"
        "Date: Sun, 23 Jul 2023 05:09:52 +0000\r\n"
        f"Subject: {subject}\r\n"
        "To: victim@example.org\r\n\r\n"
        f"{body}\r\n"
    )
    headers = ["From: Dana <dana@gmail.com>", f"Subject: Fwd: {subject}", FORWARDER_AUTH,
               "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8"]
    return eml(headers, text)


def risk(data: bytes):
    return scan_bytes(data).risk_assessment


def test_reply_scam_in_brand_name_is_phishing():
    data = gmail_forward(
        "Facebook <>", "Someone tried to Iog in To Your Account, User lD : you",
        "Someone tried to log in to your account! We are sending you this email to verify it's really you.\r\n"
        "Report the user (mailto:solutionteam-recognized@hotmail.com?subject=Report)",
    )
    r = risk(data)
    assert r.verdict == Verdict.PHISHING
    assert {"SND-001", "URL-008", "CNT-010"} <= set(r.triggering_rule_ids)
    assert "forward" in r.explanation


def test_comma_in_display_name_does_not_hide_the_brand():
    data = gmail_forward(
        '"Microsoft account team", _ <no-reply@access-accsecurity.example>',
        "Microsoft account unusual signin activity",
        "We detected something unusual about a recent sign-in.\r\n"
        "Report The User (mailto:solutionteam02@gmail.com?subject=unusual)",
    )
    r = risk(data)
    assert r.risk_level in (RiskLevel.MEDIUM, RiskLevel.HIGH)
    assert {"SND-001", "SND-002", "URL-008"} <= set(r.triggering_rule_ids)


def test_octal_ip_behind_gmail_redirect():
    data = gmail_forward(
        "Cloud Storage <alert@icloudstorage-ag.example>", "Urgent: Secure Your Cloud Storage Now",
        "We couldn't charge your payment method. Update your billing information.\r\n"
        f"Your Cloud Access Will Be Suspended. Update Payment Method ({wrap('http://010036057340/4UuOLz')})",
    )
    r = risk(data)
    assert r.verdict == Verdict.SUSPICIOUS
    assert {"SND-001", "URL-005"} <= set(r.triggering_rule_ids)


def test_unknown_brand_with_no_tld_sender():
    data = gmail_forward(
        "Norton Protection Services <9gi3566j@3exw4h8vyob1unh7ojj7t6b9p6e2>",
        "Norton Antivirus: Your coverage has ended",
        "Your security subscription has expired. Renew your license now.\r\n"
        f"Renew Now <{wrap('http://byhrzus96c3.adhocbare.example/cl/209')}>",
    )
    r = risk(data)
    assert r.verdict == Verdict.SUSPICIOUS
    assert {"SND-001", "SND-002"} <= set(r.triggering_rule_ids)


def test_shortener_behind_gmail_redirect_is_seen():
    data = eml(["Subject: Fwd: You have won", FORWARDER_AUTH], f"congrats, you've been selected {wrap('https://t.co/V8LuH7')}")
    hosts = {u.hostname for u in parse_email(data).urls}
    assert {"www.google.com", "t.co"} <= hosts


def test_legit_alert_forwarded_by_a_friend_stays_low():
    data = gmail_forward(
        "Facebook <security@facebookmail.com>", "New login to Facebook",
        f"We noticed a new login from a new device. Review it at {wrap('https://www.facebook.com/settings')}",
    )
    r = risk(data)
    assert r.verdict == Verdict.LIKELY_LEGITIMATE and "URL-008" not in r.triggering_rule_ids


def test_forward_as_attachment_checks_the_attached_sender():
    inner = "From: PayPal Service <service@pay-notices.example>\r\nSubject: Verify\r\n\r\nVerify your account."
    body = (
        "--B\r\nContent-Type: text/plain\r\n\r\nSee below.\r\n"
        f"--B\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment\r\n\r\n{inner}\r\n--B--\r\n"
    )
    data = eml(["From: Dana <dana@gmail.com>", FORWARDER_AUTH, "MIME-Version: 1.0",
                "Content-Type: multipart/mixed; boundary=\"B\""], body)
    parsed = parse_email(data)
    assert parsed.forwarded.source == "attachment"
    assert parsed.forwarded.sender.domain == "pay-notices.example"
    assert "SND-001" in risk(data).triggering_rule_ids


def test_gmail_fields_path_reads_the_forward_too():
    email = parse_fields({
        "from": "Dana <dana@gmail.com>", "subject": "Fwd: Microsoft account alert",
        "plain_body": "---------- Forwarded message ---------\nFrom: Microsoft <x@acc-security.example>\n\n"
                      "Report the user (mailto:team02@gmail.com)",
    })
    assert email.forwarded.sender.domain == "acc-security.example"
    assert email.mailto_addresses == ["team02@gmail.com"]
