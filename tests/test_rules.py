"""One positive and one negative case per rule (where the rule can fire), on synthetic emails."""

import pytest

from tests.conftest import TRUSTED_AUTH, eml, status

M, N, NA, U = "matched", "not_matched", "not_applicable", "undetermined"


def html(body: str) -> bytes:
    return eml(["MIME-Version: 1.0", "Content-Type: text/html; charset=utf-8"], f"<html><body>{body}</body></html>")


def attach(filename: str, ctype: str = "application/octet-stream") -> bytes:
    body = (
        "--B\r\nContent-Type: text/plain\r\n\r\nSee attached.\r\n"
        f"--B\r\nContent-Type: {ctype}\r\nContent-Disposition: attachment; filename=\"{filename}\"\r\n\r\nAAAA\r\n--B--\r\n"
    )
    return eml(["MIME-Version: 1.0", "Content-Type: multipart/mixed; boundary=\"B\""], body)


def auth(results: str) -> bytes:
    return eml([f"Authentication-Results: mx.google.com; {results}"])


CASES = [
    # ---------------- Sender
    ("SND-001", eml(["From: PayPal Service <service@pay-notices.example>"]), M),
    ("SND-001", eml(["From: PayPal <service@paypal.com>"]), N),
    ("SND-001", eml(["From: Billing <paypal-billing@pay-notices.example>"]), M),
    ("SND-001", eml(["From: Facebook <>"]), M),  # brand name with no address at all
    ("SND-001", eml(["From: \"Microsoft account team\", _ <no-reply@acc-security.example>"]), M),  # comma split the name
    ("SND-001", eml(["From: Norton Protection Services <x@3exw4h8vyob1unh7ojj7t6b9p6e2>"]), M),  # no TLD
    ("SND-001", eml(["From: =?utf-8?b?15PXldeQ16gg15nXqdeo15DXnA==?= <info@post-il.example>"]), M),  # "דואר ישראל"
    ("SND-001", eml(["From: =?utf-8?b?15PXldeQ16gg15nXqdeo15DXnA==?= <info@israelpost.co.il>"]), N),
    ("SND-001", eml(["From: =?utf-8?b?15HXmdeY15XXlyDXnNeQ15XXnteZ?= <info@btl.gov.il>"]), N),  # "ביטוח לאומי" is not Bank Leumi
    ("SND-001", eml(["From: Visa Cal <info@cal-online.co.il>"]), N),  # the more specific brand wins
    ("SND-001", eml(["From: Dana <dana@mail.example>"], "---------- Forwarded message ---------\r\nFrom: PayPal <service@pay-notices.example>\r\nSubject: Hi\r\n\r\nBody"), M),
    ("SND-001", eml(["From: Dana <dana@mail.example>"], "---------- Forwarded message ---------\r\nFrom: PayPal <service@paypal.com>\r\nSubject: Hi\r\n\r\nBody"), N),
    ("SND-002", eml(["From: Microsoft Support <help@desk.example>"]), M),
    ("SND-002", eml(["From: Microsoft Support <help@microsoft.com>"]), N),
    ("SND-002", eml(["From: help@desk.example"]), NA),
    ("SND-003", eml(["From: \"service@paypal.com\" <x@evil.example>"]), M),
    ("SND-003", eml(["From: \"x@evil.example\" <x@evil.example>"]), N),
    ("SND-004", eml(["From: M1CR0S0FT Team <team@alerts.example>"]), M),
    ("SND-004", eml(["From: Team 365 <team@alerts.example>"]), N),
    ("SND-005", eml(["From: P A Y P A L <team@alerts.example>"]), M),
    ("SND-005", eml(["From: A B C <team@alerts.example>"]), N),
    ("SND-006", eml(["Reply-To: collect@other.example"]), M),
    ("SND-006", eml(["Reply-To: support@mail.shop.example"]), N),
    ("SND-006", eml(), NA),
    ("SND-007", eml(["From: Billing <billing@paypai.com>"]), M),
    ("SND-007", eml(["From: Billing <billing@paypal.com>"]), N),
    ("SND-007", eml(["From: Billing <billing@gooogle.com>"]), M),
    ("SND-008", eml(["From: =?utf-8?b?0YBheXBhbA==?= <a@x.example>"]), M),  # Cyrillic 'р' + "aypal"
    ("SND-008", eml(["From: =?utf-8?b?0JjQstCw0L0=?= <ivan@x.example>"]), N),  # "Иван": non-Latin name is fine
    ("SND-009", eml(["From: Alerts <a@paypal.com.secure-check.example>"]), M),
    ("SND-009", eml(["From: Alerts <a@mail.paypal.com>"]), N),
    ("SND-009", eml(), NA),
    ("SND-010", eml(["From: =?utf-8?b?U2hvcOKAiw==?= <news@shop.example>"]), M),  # "Shop" + U+200B
    ("SND-010", eml(), N),
    # ---------------- URL
    ("URL-001", b"go to http://known-bad.test/x", M),
    ("URL-001", b"go to https://safe.example/x", N),
    ("URL-001", b"no links here", NA),
    ("URL-002", html('<a href="https://evil.example/x">https://www.paypal.com</a>'), M),
    ("URL-002", html('<a href="https://evil.example/x">click here</a>'), N),
    ("URL-002", html('<a href="https://www.paypal.com/a">paypal.com</a>'), N),
    ("URL-003", b"login at https://paypa1.com/login", M),
    ("URL-003", b"login at https://g00gle-login.example/login", M),
    ("URL-003", b"login at https://www.paypal.com/login", N),
    ("URL-004", b"http://a1.example http://a2.example http://a3.example http://a4.example http://a5.example", M),
    ("URL-004", b"http://a1.example/x http://www.a1.example/y", N),
    ("URL-005", b"see http://203.0.113.9/login", M),
    ("URL-005", b"see http://3405803785/login", M),  # integer form of an IPv4 address
    ("URL-005", b"see http://010036057340/login", M),  # octal form, as browsers read it
    ("URL-005", b"see http://0x7f.1/login", M),  # shortened hex form
    ("URL-005", b"see https://www.google.com/url?q=http://203.0.113.9/x&source=gmail&sa=E", M),  # behind a redirect
    ("URL-005", b"see http://host.example/login", N),
    ("URL-006", b"see http://xn--pypal-4ve.com/", M),
    ("URL-006", b"see http://paypal.com/", N),
    ("URL-007", b"see https://bit.ly/abc", M),
    ("URL-007", b"see https://www.google.com/url?q=https://t.co/abc&source=gmail&sa=E", M),
    ("URL-007", b"see https://shop.example/abc", N),
    ("URL-002", html('<a href="https://www.google.com/url?q=https://www.paypal.com/x&amp;sa=E">https://www.google.com/url?q=https://www.paypal.com/x&amp;sa=E</a>'), N),
    ("URL-008", eml(["Subject: Microsoft account unusual sign-in"], "Report the user (mailto:team-recognized@gmail.com?subject=Report)"), M),
    ("URL-008", html('<a href="mailto:support-team@hotmail.com">Contact Facebook support</a>').replace(b"From: Shop", b"From: Facebook"), M),
    ("URL-008", eml(["Subject: Lunch?"], "Write to me at mailto:friend@gmail.com"), N),  # no brand named
    ("URL-008", eml(["Subject: PayPal receipt"], "Questions? mailto:help@paypal.com"), N),  # not a webmail box
    ("URL-008", eml(["From: Dana <dana@gmail.com>", "Subject: Fwd: PayPal receipt"], "---------- Forwarded message ---------\r\nFrom: PayPal <service@paypal.com>\r\nTo: <mailto:dana@gmail.com>\r\n\r\nThanks"), NA),  # the forward's own parties are not contacts
    ("URL-008", eml(), NA),
    # ---------------- Authentication
    ("AUTH-001", auth("spf=softfail; dkim=pass; dmarc=pass"), M),
    ("AUTH-001", auth("spf=neutral; dkim=pass; dmarc=pass"), N),
    ("AUTH-001", auth("spf=temperror; dkim=pass; dmarc=pass"), U),
    ("AUTH-002", auth("spf=pass; dkim=fail; dmarc=pass"), M),
    ("AUTH-002", auth("spf=pass; dkim=fail; dkim=pass; dmarc=pass"), N),  # one valid signature is enough
    ("AUTH-003", auth("spf=pass; dkim=pass; dmarc=fail"), M),
    ("AUTH-003", eml([TRUSTED_AUTH]), N),
    ("AUTH-003", eml(), U),  # no trusted source
    ("AUTH-004", auth("dkim=pass; dmarc=pass"), M),
    ("AUTH-004", auth("spf=none; dkim=pass; dmarc=pass"), M),
    ("AUTH-004", eml([TRUSTED_AUTH]), N),
    ("AUTH-005", auth("spf=pass; dkim=none; dmarc=pass"), M),
    ("AUTH-005", eml([TRUSTED_AUTH]), N),
    ("AUTH-006", auth("spf=pass; dkim=pass"), M),
    ("AUTH-006", eml([TRUSTED_AUTH]), N),
    ("AUTH-006", eml(["Authentication-Results: other.example; dmarc=pass"]), U),
    # ---------------- Attachment
    ("ATT-001", attach("setup.exe"), M),
    ("ATT-001", attach("report.pdf", "application/pdf"), N),
    ("ATT-001", eml(), NA),
    ("ATT-002", attach("invoice.pdf.exe"), M),
    ("ATT-002", attach("backup.tar.gz"), N),
    ("ATT-003", attach("report.pdf", "image/png"), M),
    ("ATT-003", attach("report.pdf", "application/pdf"), N),
    ("ATT-003", attach("data.bin"), NA),
    ("ATT-004", attach("files.zip", "application/zip"), M),
    ("ATT-004", attach("disk.iso"), M),
    ("ATT-004", attach("report.pdf", "application/pdf"), N),
    ("ATT-005", attach("budget.xlsm"), M),
    ("ATT-005", attach("budget.xlsx"), N),
    ("ATT-006", attach("invoice‮fdp.exe"), M),
    ("ATT-006", attach("report.pdf      .exe"), M),
    ("ATT-006", attach("report.pdf", "application/pdf"), N),
    # ---------------- Header
    ("HDR-001", b"From: a@b.example\r\nTo: c@d.example\r\nSubject: x\r\n\r\nbody", M),  # no Date
    ("HDR-001", eml(), N),
    ("HDR-002", eml(["Subject: one", "Subject: two"]), M),
    ("HDR-002", eml(["Received: from a by b; Tue, 01 Dec 2026 09:00:01 +0000", "Received: from c by a; Tue, 01 Dec 2026 09:00:00 +0000"]), N),
    ("HDR-003", eml(["From: <bad@@example>"]), M),
    ("HDR-003", eml(), N),
    ("HDR-004", eml(["Message-ID:"]).replace(b"Message-ID:\r\n", b""), M),
    ("HDR-004", eml(), N),
    ("HDR-005", eml(["Message-ID: 12345"]), M),
    ("HDR-005", eml(), N),
    ("HDR-006", eml(["Date: Tue, 01 Dec 2099 09:00:00 +0000"]), M),
    ("HDR-006", eml(), N),
    ("HDR-006", eml(["Date: not a date"]), U),
    ("HDR-007", eml(["Received: from a by b; Tue, 01 Dec 2026 08:00:00 +0000", "Received: from c by a; Tue, 01 Dec 2026 12:00:00 +0000"]), M),
    ("HDR-007", eml(["Received: from a by b"]), M),
    ("HDR-007", eml(["Received: from a by b; Tue, 01 Dec 2026 09:00:01 +0000", "Received: from c by a; Tue, 01 Dec 2026 09:00:00 +0000"]), N),
    ("HDR-007", eml(), NA),
    ("HDR-008", eml(["MIME-Version: 1.0", "Content-Type: multipart/mixed"], "no boundary"), M),
    ("HDR-008", attach("report.pdf", "application/pdf"), N),
    # ---------------- Content
    ("CNT-001", eml(body="Please act now, this offer expires today."), M),
    ("CNT-001", eml(body="See you at the meeting next week."), N),
    ("CNT-002", eml(body="Your account will be suspended."), M),
    ("CNT-002", eml(body="Your order has shipped."), N),
    ("CNT-003", eml(body="Please verify your password here."), M),
    ("CNT-003", eml(body="Your password was changed by you yesterday."), N),
    ("CNT-004", eml(body="Buy gift cards and send me the codes."), M),
    ("CNT-004", eml(body="Thanks for your order."), N),
    ("CNT-005", eml(body="Congratulations, you have won a prize!"), M),
    ("CNT-005", eml(body="Thanks for your order."), N),
    ("CNT-006", eml(body="Keep this between us for now."), M),
    ("CNT-006", eml(body="Share this with the team."), N),
    ("CNT-007", eml(body="This is a request from the CEO."), M),
    ("CNT-007", eml(body="Thanks for your order."), N),
    ("CNT-008", eml(body="YOUR ACCOUNT IS LOCKED, PLEASE RESPOND TODAY OR LOSE EVERYTHING"), M),
    ("CNT-008", eml(body="Your account settings were updated today. Nothing else changed this week."), N),
    ("CNT-008", eml(["Subject: Hi"], body="Ok"), NA),
    ("CNT-009", eml(body="Act now!!! Do not wait"), M),
    ("CNT-009", eml(body="Thanks! See you."), N),
    ("CNT-010", eml(body="Confirm your pa$$w0rd now"), M),
    ("CNT-010", eml(body="Enter your p a s s w o r d"), M),
    ("CNT-010", eml(body="Please sign-in to the portal and log-in again."), N),
    ("CNT-010", eml(["Subject: Someone tried to Iog in To Your Account, User lD : you"]), M),  # capital I for small l
    ("CNT-010", eml(body="Your ID card is ready. Idea: visit Iowa, see ld docs."), N),
    ("CNT-002", eml(body="Someone tried to log in to your account from a new device."), M),
    ("CNT-002", eml(body="Your security subscription has expired."), M),
    ("CNT-003", eml(body="We are sending you this email to verify it's really you."), M),
    ("CNT-004", eml(["Content-Type: text/plain; charset=utf-8"], "We couldn’t charge your payment method."), M),
    ("CNT-011", eml(body="Reply with your social security number and date of birth."), M),
    ("CNT-011", eml(body="Reply with your preferred meeting time."), N),
    ("CNT-001", b"", NA),
]


@pytest.mark.parametrize("rule_id,data,expected", CASES, ids=[f"{c[0]}-{i}" for i, c in enumerate(CASES)])
def test_rule(rule_id, data, expected):
    assert status(data, rule_id) == expected


def test_every_rule_has_a_positive_case():
    from deckard.engine import ALL_RULE_IDS
    positive = {c[0] for c in CASES if c[2] == M}
    assert positive == set(ALL_RULE_IDS)
