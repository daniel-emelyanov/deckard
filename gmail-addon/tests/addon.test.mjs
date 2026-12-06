// Unit tests of the Apps Script client with stubbed Gmail events and services.
// Run: node --test gmail-addon/tests/
import assert from "node:assert/strict";
import { test } from "node:test";
import { cardText, findCall, loadAddon, readManifest, readSample } from "./harness.mjs";

const KEY = "addon-key-for-tests-0123456789";
const PROPS = { DECKARD_ORIGIN: "https://deckard.example.com", DECKARD_ADDON_KEY: KEY };
const TOKEN = "gmail-temporary-token-SECRET";
const EVENT = { gmail: { messageId: "msg-123", threadId: "thr-1", accessToken: TOKEN }, parameters: { messageId: "msg-123" } };
const SCAN_ID = "0b6f3a52-6a35-4c1e-9a43-3c3f0e3c1a11";

function summary(extra = {}) {
  return JSON.stringify({
    scan_id: SCAN_ID, verdict: "phishing", risk_level: "critical", score: 46,
    decision_method: "weighted_scoring", triggering_rule_ids: ["AUTH-003"], data_sufficiency: "sufficient",
    input_mode: "raw_mime", matched_count: 16, limited_analyzers: [],
    findings: [
      { rule_id: "AUTH-003", rule_name: "DMARC Failure", severity: "high", analyzer: "authentication", weight: 8 },
      { rule_id: "ATT-002", rule_name: "Double Extension", severity: "critical", analyzer: "attachment", weight: 5 },
      { rule_id: "URL-003", rule_name: "Lookalike Domain", severity: "high", analyzer: "url", weight: 5 },
    ],
    report_path: `/report/${SCAN_ID}`, ...extra,
  });
}

function scanWith(options) {
  const loaded = loadAddon({ properties: PROPS, message: { raw: readSample("phishing.eml") }, ...options });
  const response = loaded.addon.onScanClick(EVENT);
  const card = findCall(response, "updateCard")[0];
  return { ...loaded, card, text: cardText(card) };
}

test("opening a message reads nothing and sends nothing", () => {
  const { addon, counters } = loadAddon({ properties: PROPS, message: { raw: "x" } });
  const cards = addon.onGmailMessageOpen({ gmail: { messageId: "msg-1", accessToken: TOKEN } });
  addon.onGmailMessageOpen({ gmail: { messageId: "msg-2", accessToken: TOKEN } }); // switching messages
  assert.equal(counters.setToken + counters.getMessageById + counters.reads + counters.fetches.length, 0);
  const text = cardText(cards[0]);
  assert.match(text, /Scan with Deckard/);
  assert.match(text, /Nothing is read before you click/);
  assert.equal(findCall(cards[0], "setParameters")[0].messageId, "msg-1");
});

test("missing or unsafe configuration fails closed", () => {
  for (const props of [{}, { ...PROPS, DECKARD_ORIGIN: "http://deckard.example.com" },
                       { ...PROPS, DECKARD_ORIGIN: "https://deckard.example.com/evil" },
                       { ...PROPS, DECKARD_ORIGIN: "https://user@deckard.example.com" },
                       { ...PROPS, DECKARD_ADDON_KEY: "short" }]) {
    const { addon, counters } = loadAddon({ properties: props, message: { raw: "x" } });
    const open = cardText(addon.onGmailMessageOpen(EVENT)[0]);
    assert.match(open, /not configured/);
    const click = cardText(findCall(addon.onScanClick(EVENT), "updateCard")[0]);
    assert.match(click, /not configured/);
    assert.equal(counters.reads + counters.fetches.length, 0);
  }
});

test("a click reads exactly the selected message once and sends it once", () => {
  const { counters, text } = scanWith({ fetch: () => ({ code: 200, text: summary() }) });
  assert.equal(counters.getMessageById, 1);
  assert.deepEqual(counters.messageIds, ["msg-123"]);
  assert.equal(counters.token, TOKEN);
  assert.equal(counters.reads, 1); // getRawContent only
  assert.equal(counters.threadOrSearch, 0);
  assert.equal(counters.fetches.length, 1);
  const { url, params } = counters.fetches[0];
  assert.equal(url, "https://deckard.example.com/api/gmail/scan");
  assert.equal(params.contentType, "message/rfc822");
  assert.equal(params.followRedirects, false);
  assert.equal(params.headers.Authorization, `Bearer ${KEY}`);
  assert.ok(!JSON.stringify(params).includes(TOKEN), "Gmail token must never reach Deckard");
  assert.match(text, /Phishing/);
});

test("the card shows verdict and score exactly as returned, up to three findings, and the report link", () => {
  const { card, text } = scanWith({ fetch: () => ({ code: 200, text: summary() }) });
  assert.match(text, /Risk CRITICAL · score 46\/100/);
  assert.match(text, /Top findings \(3 of 16 matched\)/);
  const order = ["AUTH-003", "ATT-002", "URL-003"].map((id) => text.indexOf(id));
  assert.deepEqual([...order].sort((a, b) => a - b), order);
  const link = findCall(card, "setUrl")[0];
  assert.equal(link, `https://deckard.example.com/report/${SCAN_ID}`);
  assert.match(text, /See Full Analysis/);
});

test("critical override and limited data are stated, not hidden", () => {
  const body = summary({ decision_method: "critical_override", triggering_rule_ids: ["URL-001"], score: 12,
                         data_sufficiency: "limited", limited_analyzers: ["header"] });
  const { text } = scanWith({ fetch: () => ({ code: 200, text: body }) });
  assert.match(text, /Critical override<\/b> by URL-001/);
  assert.match(text, /score 12\/100/);
  assert.match(text, /Data sufficiency: LIMITED.*\(Header\)/);
});

test("insufficient data is not shown as a clean result", () => {
  const body = summary({ verdict: "likely_legitimate", risk_level: "low", score: 0, data_sufficiency: "insufficient",
                         findings: [], matched_count: 0 });
  const { text } = scanWith({ fetch: () => ({ code: 200, text: body }) });
  assert.match(text, /Insufficient data \(engine verdict\)/);
  assert.match(text, /not a reliable result/);
  assert.match(text, /No rule matched/);
});

test("if Gmail refuses the original message, only Gmail's fields are sent and coverage is marked", () => {
  const fields = { subject: "S", from: "A <a@x.example>", reply_to: "", plain_body: "body", html_body: "<p>body</p>" };
  const { counters, text } = scanWith({
    message: { rawThrows: true, fields },
    fetch: () => ({ code: 200, text: summary({ input_mode: "gmail_fields", data_sufficiency: "limited",
                                                limited_analyzers: ["authentication", "header", "attachment"] }) }),
  });
  const { params } = counters.fetches[0];
  assert.equal(params.contentType, "application/json");
  const sent = JSON.parse(Buffer.from(new Int8Array(params.payload).buffer).toString("utf8"));
  assert.deepEqual(Object.keys(sent).sort(), ["from", "html_body", "plain_body", "reply_to", "subject"]);
  assert.match(text, /Limited coverage/);
});

test("unreadable message: explicit card, nothing sent", () => {
  const { counters, text } = scanWith({ message: { rawThrows: true, fieldsThrow: true, fields: {} } });
  assert.equal(counters.fetches.length, 0);
  assert.match(text, /Message data unavailable/);
});

test("event without message or token: nothing read", () => {
  const { addon, counters } = loadAddon({ properties: PROPS, message: { raw: "x" } });
  const text = cardText(findCall(addon.onScanClick({ gmail: { messageId: "m" } }), "updateCard")[0]);
  assert.match(text, /No message selected/);
  assert.equal(counters.getMessageById + counters.fetches.length, 0);
});

test("a different message than the card was built for is refused", () => {
  const { addon, counters } = loadAddon({ properties: PROPS, message: { raw: "x" } });
  const event = { ...EVENT, parameters: { messageId: "other" } };
  const text = cardText(findCall(addon.onScanClick(event), "updateCard")[0]);
  assert.match(text, /Message changed/);
  assert.equal(counters.getMessageById + counters.fetches.length, 0);
});

test("oversized message is never sent", () => {
  const { counters, text } = scanWith({ message: { raw: "Subject: x\r\n\r\n" + "a".repeat(1048577) } });
  assert.equal(counters.fetches.length, 0);
  assert.match(text, /Message too large/);
});

test("backend states: rejected key, server off, 413, 5xx, redirect, garbage, network error", () => {
  const cases = [
    [{ code: 401, text: '{"error":"unauthorized"}' }, /Access rejected/],
    [{ code: 503, text: '{"error":"not_configured"}' }, /add-on access is off/],
    [{ code: 413, text: "{}" }, /Message too large/],
    [{ code: 500, text: "boom" }, /Scan failed.*HTTP 500/s],
    [{ code: 302, text: "" }, /Scan failed.*HTTP 302/s],
    [{ code: 200, text: "<html>not json</html>" }, /Unexpected answer/],
    [{ code: 200, text: summary({ scan_id: "../../evil" }) }, /Unexpected answer/],
    [{ code: 200, text: summary({ verdict: "safe" }) }, /Unexpected answer/],
  ];
  for (const [answer, pattern] of cases) {
    assert.match(scanWith({ fetch: () => answer }).text, pattern);
  }
  const thrown = scanWith({ fetch: () => { throw new Error("DNS"); } });
  assert.match(thrown.text, /Deckard unreachable/);
});

test("server text in the card is escaped", () => {
  const body = summary({ findings: [{ rule_id: "CNT-001", rule_name: "<b>x</b><a href='https://evil'>", severity: "low",
                                       analyzer: "content", weight: 0 }] });
  const { text } = scanWith({ fetch: () => ({ code: 200, text: body }) });
  assert.ok(!text.includes("<a href"));
  assert.match(text, /&lt;b&gt;x&lt;\/b&gt;/);
  assert.match(text, /informational, adds no score/);
});

test("logs carry only outcome, scan id and duration", () => {
  const { logs } = scanWith({ fetch: () => ({ code: 200, text: summary() }) });
  assert.equal(logs.length, 1);
  const entry = JSON.parse(logs[0]);
  assert.deepEqual(Object.keys(entry).sort(), ["event", "ms", "outcome", "scanId"]);
  assert.equal(entry.scanId, SCAN_ID);
  assert.ok(!logs[0].includes("paypa1") && !logs[0].includes(TOKEN) && !logs[0].includes(KEY));
});

test("manifest: exact scopes, narrow allowlists, trigger", () => {
  const m = readManifest();
  assert.deepEqual(m.oauthScopes, [
    "https://www.googleapis.com/auth/gmail.addons.execute",
    "https://www.googleapis.com/auth/gmail.addons.current.message.action",
    "https://www.googleapis.com/auth/script.external_request",
  ]);
  assert.deepEqual(m.urlFetchWhitelist, ["https://deckard.example.com/api/gmail/scan"]);
  assert.deepEqual(m.addOns.common.openLinkUrlPrefixes, ["https://deckard.example.com/report/"]);
  assert.equal(m.addOns.gmail.contextualTriggers[0].onTriggerFunction, "onGmailMessageOpen");
  assert.ok(!JSON.stringify(m).match(/mail\.google\.com\/|gmail\.readonly|gmail\.modify|readonly"/));
});
