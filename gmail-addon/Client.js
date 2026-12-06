// Deckard Gmail add-on: the one HTTPS request to Deckard and the check of its answer.

var VERDICTS = ["likely_legitimate", "suspicious", "phishing"];
var LEVELS = ["low", "medium", "high", "critical"];
var SUFFICIENCY = ["sufficient", "limited", "insufficient"];
var SEVERITIES = ["low", "medium", "high", "critical"];
var SCAN_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
var RULE_ID_PATTERN = /^[A-Z]{3,4}-\d{3}$/;

/** UTF-8 bytes of a string (Apps Script byte arrays). */
function utf8Bytes(text) {
  return Utilities.newBlob(text).getBytes();
}

/**
 * Builds the request for one message. Returns {payloadBytes, contentType} or {error: "too_large"}.
 * Size is checked here first, so an oversized message is never sent.
 */
function buildRequest(message) {
  var bytes, contentType;
  if (message.mode === "raw_mime") {
    bytes = utf8Bytes(message.body);
    contentType = "message/rfc822";
  } else {
    bytes = utf8Bytes(JSON.stringify(message.fields));
    contentType = "application/json";
  }
  if (bytes.length > MAX_MESSAGE_BYTES) {
    return { error: "too_large" };
  }
  return { payloadBytes: bytes, contentType: contentType };
}

/** Sends the message to Deckard. Returns {summary} or {error, status}. Never throws. */
function sendToDeckard(config, request) {
  var response;
  try {
    response = UrlFetchApp.fetch(config.origin + SCAN_PATH, {
      method: "post",
      contentType: request.contentType,
      payload: request.payloadBytes,
      headers: { Authorization: "Bearer " + config.key },
      followRedirects: false,       // email content and the key must not be re-sent elsewhere
      muteHttpExceptions: true,
      validateHttpsCertificates: true
    });
  } catch (err) {
    return { error: "unreachable", status: 0 };
  }
  var status = response.getResponseCode();
  if (status === 200) {
    var summary = parseSummary(response.getContentText());
    return summary ? { summary: summary } : { error: "bad_response", status: status };
  }
  if (status === 401 || status === 403) return { error: "rejected", status: status };
  if (status === 413) return { error: "too_large", status: status };
  if (status === 503 && errorCode(response) === "not_configured") return { error: "server_not_configured", status: status };
  return { error: "backend", status: status };
}

function errorCode(response) {
  try {
    return JSON.parse(response.getContentText()).error;
  } catch (err) {
    return null;
  }
}

/** Accepts only the expected shape; anything else is treated as a backend failure. */
function parseSummary(text) {
  var data;
  try {
    data = JSON.parse(text);
  } catch (err) {
    return null;
  }
  if (!data || typeof data !== "object") return null;
  if (!SCAN_ID_PATTERN.test(String(data.scan_id))) return null;
  if (VERDICTS.indexOf(data.verdict) < 0 || LEVELS.indexOf(data.risk_level) < 0) return null;
  if (SUFFICIENCY.indexOf(data.data_sufficiency) < 0) return null;
  if (typeof data.score !== "number" || data.score % 1 !== 0 || data.score < 0 || data.score > 100) return null;
  if (!Array.isArray(data.findings) || !Array.isArray(data.limited_analyzers)) return null;
  var findings = [];
  var seen = {};
  for (var i = 0; i < data.findings.length && findings.length < 3; i++) {
    var f = data.findings[i];
    if (!f || !RULE_ID_PATTERN.test(String(f.rule_id)) || seen[f.rule_id]) continue;
    if (SEVERITIES.indexOf(f.severity) < 0) continue;
    seen[f.rule_id] = true;
    findings.push({ ruleId: f.rule_id, name: String(f.rule_name || ""), severity: f.severity,
                    analyzer: String(f.analyzer || ""), weight: Number(f.weight) || 0 });
  }
  return {
    scanId: data.scan_id,
    verdict: data.verdict,
    riskLevel: data.risk_level,
    score: data.score,
    criticalOverride: data.decision_method === "critical_override",
    triggeringRuleIds: Array.isArray(data.triggering_rule_ids) ? data.triggering_rule_ids.map(String) : [],
    dataSufficiency: data.data_sufficiency,
    inputMode: data.input_mode === "gmail_fields" ? "gmail_fields" : "raw_mime",
    matchedCount: Number(data.matched_count) || 0,
    findings: findings,
    limitedAnalyzers: data.limited_analyzers.map(String)
  };
}

/** The report link is built here from the validated scan id; the server's path is not trusted. */
function reportUrl(config, scanId) {
  return config.origin + REPORT_PATH + scanId;
}
