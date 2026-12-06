// Deckard Gmail add-on: entry points (named in appsscript.json and in card actions).
// Apps Script is a thin client: Deckard's server runs the same pipeline as a web upload.

/** Contextual trigger: a message was opened. Builds the card; reads no message data, sends nothing. */
function onGmailMessageOpen(e) {
  var messageId = e && e.gmail ? e.gmail.messageId : "";
  return [buildStartCard(readConfig(), messageId)];
}

/** "Scan with Deckard": read exactly this message, send it once, show the result. */
function onScanClick(e) {
  var started = Date.now();
  var config = readConfig();
  var messageId = e && e.gmail ? e.gmail.messageId : "";
  var card = scanAndBuildCard(e, config, messageId);
  log_("done", card.outcome, card.scanId, started);
  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().updateCard(card.card))
    .build();
}

function scanAndBuildCard(e, config, messageId) {
  if (!config) return { card: buildConfigMissingCard(), outcome: "not_configured" };
  var expected = e && e.parameters ? e.parameters.messageId : "";
  if (expected && messageId && expected !== messageId) {
    return { card: buildProblemCard(config, "message_changed", 0, messageId), outcome: "message_changed" };
  }
  var message = readSelectedMessage(e);
  if (message.error) return { card: buildProblemCard(config, message.error, 0, messageId), outcome: message.error };
  var request = buildRequest(message);
  if (request.error) return { card: buildProblemCard(config, request.error, 0, messageId), outcome: request.error };
  var answer = sendToDeckard(config, request);
  if (answer.error) {
    return { card: buildProblemCard(config, answer.error, answer.status, messageId), outcome: answer.error };
  }
  return { card: buildResultCard(config, answer.summary), outcome: "ok:" + answer.summary.inputMode,
           scanId: answer.summary.scanId };
}

/** Operational metadata only: outcome, Deckard scan id, duration. Never message content. */
function log_(event, outcome, scanId, started) {
  console.log(JSON.stringify({ event: "deckard_scan", outcome: outcome, scanId: scanId || null,
                               ms: Date.now() - started }));
}
