// Deckard Gmail add-on: cards. Colours and wording follow the Deckard web UI (static/style.css,
// templates/result.html). Every dynamic string is escaped: card text accepts basic HTML.

var BRAND_COLOR = "#EF2028";
var TONE_COLORS = { low: "#59C995", medium: "#E5B65B", high: "#F97316", critical: "#EF4444", unknown: "#9299A5" };
var VERDICT_LABELS = { likely_legitimate: "Likely legitimate", suspicious: "Suspicious", phishing: "Phishing" };
var ANALYZER_LABELS = { sender: "Sender", authentication: "Authentication", header: "Header",
                        content: "Content", url: "URL", attachment: "Attachment" };
var DISCLOSURE = "Clicking Scan sends this one message to your Deckard server for analysis: the original " +
    "message with its headers, including any attachments encoded inside it (or, if Gmail does not provide " +
    "the original, its sender, subject and body). Nothing is read before you click. Links are never opened.";

function escapeText(value) {
  return String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function colored(text, color) {
  return '<font color="' + color + '">' + escapeText(text) + "</font>";
}

function header(config, subtitle) {
  var h = CardService.newCardHeader().setTitle("Deckard").setSubtitle(subtitle);
  if (config) {
    h.setImageUrl(config.iconUrl).setImageStyle(CardService.ImageStyle.CIRCLE).setImageAltText("Deckard");
  }
  return h;
}

function textSection(text) {
  return CardService.newCardSection().addWidget(CardService.newTextParagraph().setText(text));
}

function scanButton(messageId, label) {
  var action = CardService.newAction().setFunctionName("onScanClick").setParameters({ messageId: String(messageId || "") });
  return CardService.newTextButton().setText(label).setOnClickAction(action)
    .setTextButtonStyle(CardService.TextButtonStyle.FILLED).setBackgroundColor(BRAND_COLOR);
}

/** Shown when a message is opened. Reads nothing from the message. */
function buildStartCard(config, messageId) {
  if (!config) return buildConfigMissingCard();
  return CardService.newCardBuilder()
    .setHeader(header(config, "Phishing detection"))
    .addSection(CardService.newCardSection()
      .addWidget(CardService.newTextParagraph().setText("Check this message for phishing indicators."))
      .addWidget(CardService.newButtonSet().addButton(scanButton(messageId, "Scan with Deckard"))))
    .addSection(textSection(escapeText(DISCLOSURE)))
    .build();
}

function buildConfigMissingCard() {
  return CardService.newCardBuilder()
    .setHeader(header(null, "Not configured"))
    .addSection(textSection(
      "<b>Deckard is not configured.</b> In the Apps Script project, set the Script properties " +
      "<b>DECKARD_ORIGIN</b> (https only) and <b>DECKARD_ADDON_KEY</b>. Nothing was read or sent."))
    .build();
}

var PROBLEMS = {
  no_message: ["No message selected", "Open a message and click Scan again. Nothing was sent."],
  message_changed: ["Message changed", "The open message changed. Click Scan on the message you want to check. Nothing was sent."],
  unavailable: ["Message data unavailable", "Gmail did not give the add-on this message's content. Nothing was sent."],
  too_large: ["Message too large", "This message is larger than Deckard's limit of " +
              Math.floor(MAX_MESSAGE_BYTES / 1024) + " KB (attachments count). It was not scanned."],
  rejected: ["Access rejected", "Deckard rejected the add-on key. Check DECKARD_ADDON_KEY in the Script properties and on the server."],
  server_not_configured: ["Deckard add-on access is off", "The Deckard server has no add-on key configured, so it refuses Gmail scans."],
  unreachable: ["Deckard unreachable", "Could not connect to Deckard. Check DECKARD_ORIGIN and that the server is up, then try again."],
  bad_response: ["Unexpected answer", "Deckard answered in an unexpected format. No result is shown."],
  backend: ["Scan failed", "Deckard returned an error. No result is shown. Try again later."]
};

function buildProblemCard(config, code, status, messageId) {
  var problem = PROBLEMS[code] || PROBLEMS.backend;
  var text = "<b>" + escapeText(problem[0]) + ".</b> " + escapeText(problem[1]);
  if (status) text += " " + escapeText("(HTTP " + status + ")");
  var builder = CardService.newCardBuilder().setHeader(header(config, problem[0])).addSection(textSection(text));
  if (messageId && code !== "too_large" && code !== "no_message") {
    builder.addSection(CardService.newCardSection()
      .addWidget(CardService.newButtonSet().addButton(scanButton(messageId, "Try again"))));
  }
  return builder.build();
}

/** The result: verdict and score exactly as returned, then up to three findings, then the link. */
function buildResultCard(config, s) {
  var insufficient = s.dataSufficiency === "insufficient";
  var tone = TONE_COLORS[insufficient ? "unknown" : s.riskLevel];
  var verdictLabel = VERDICT_LABELS[s.verdict];

  var result = CardService.newCardSection().setHeader("Result")
    .addWidget(CardService.newDecoratedText()
      .setTopLabel(insufficient ? "Insufficient data (engine verdict)" : "Verdict")
      .setText("<b>" + colored(verdictLabel, tone) + "</b>")
      .setBottomLabel("Risk " + s.riskLevel.toUpperCase() + " · score " + s.score + "/100")
      .setWrapText(true));
  var notes = [];
  if (s.criticalOverride) {
    notes.push("<b>Critical override</b> by " + escapeText(s.triggeringRuleIds.join(", ")) +
               ": forces CRITICAL / PHISHING. The score is kept for reference.");
  }
  if (insufficient) {
    notes.push("No rule could reach a decision, so this is not a reliable result.");
  } else if (s.dataSufficiency === "limited") {
    notes.push("<b>Data sufficiency: LIMITED.</b> Some checks could not run" +
               (s.limitedAnalyzers.length ? " (" + escapeText(s.limitedAnalyzers.map(analyzerLabel).join(", ")) + ")" : "") +
               ", so a low score does not mean the message is safe.");
  }
  if (s.inputMode === "gmail_fields") {
    notes.push("<b>Limited coverage:</b> Gmail did not provide the original message. Only From, Reply-To, Subject " +
               "and the body were analyzed; header, authentication and attachment checks did not run.");
  }
  if (notes.length) result.addWidget(CardService.newTextParagraph().setText(notes.join("<br>")));

  var findings = CardService.newCardSection()
    .setHeader("Top findings (" + s.findings.length + " of " + s.matchedCount + " matched)");
  if (!s.findings.length) {
    findings.addWidget(CardService.newTextParagraph().setText("No rule matched."));
  }
  s.findings.forEach(function (f) {
    findings.addWidget(CardService.newDecoratedText()
      .setTopLabel(f.severity.toUpperCase() + " · " + analyzerLabel(f.analyzer))
      .setText(colored(f.ruleId, TONE_COLORS[f.severity]) + " " + escapeText(f.name))
      .setBottomLabel(f.weight > 0 ? "+" + f.weight + " to the score" : "informational, adds no score")
      .setWrapText(true));
  });

  var link = CardService.newOpenLink().setUrl(reportUrl(config, s.scanId))
    .setOpenAs(CardService.OpenAs.FULL_SIZE).setOnClose(CardService.OnClose.NOTHING);
  var actions = CardService.newCardSection()
    .addWidget(CardService.newButtonSet().addButton(CardService.newTextButton().setText("See Full Analysis")
      .setOpenLink(link).setTextButtonStyle(CardService.TextButtonStyle.FILLED).setBackgroundColor(BRAND_COLOR)))
    .addWidget(CardService.newTextParagraph().setText(
      escapeText("Opens this scan in Deckard (sign in if asked). Scan " + s.scanId)));

  return CardService.newCardBuilder()
    .setHeader(header(config, "Scan result"))
    .addSection(result).addSection(findings).addSection(actions)
    .build();
}

function analyzerLabel(name) {
  return ANALYZER_LABELS[name] || String(name);
}
