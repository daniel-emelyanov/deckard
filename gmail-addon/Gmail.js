// Deckard Gmail add-on: reads exactly one message, only after the user clicks "Scan with Deckard".
// Never traverses the thread, searches the mailbox or changes mail. The Gmail access token is used
// only for GmailApp here and is never sent to Deckard.

/**
 * Reads the selected message from a button-click event.
 * Returns {mode: "raw_mime", body: string} with the original message ("Show original"),
 * or, if Gmail refuses the original under the action scope, {mode: "gmail_fields", fields: {...}}
 * with only what Gmail returned, or {error: "no_message" | "unavailable"}.
 */
function readSelectedMessage(e) {
  var gmail = e && e.gmail;
  if (!gmail || !gmail.messageId || !gmail.accessToken) {
    return { error: "no_message" };
  }
  var message;
  try {
    GmailApp.setCurrentMessageAccessToken(gmail.accessToken);
    message = GmailApp.getMessageById(gmail.messageId);
  } catch (err) {
    return { error: "unavailable" };
  }
  if (!message) {
    return { error: "unavailable" };
  }
  try {
    var raw = message.getRawContent();
    if (raw) {
      return { mode: "raw_mime", body: raw };
    }
  } catch (err) {
    // Not documented for the action scope; fall through to the fields Google's own examples read.
  }
  try {
    return {
      mode: "gmail_fields",
      fields: {
        subject: String(message.getSubject() || ""),
        from: String(message.getFrom() || ""),
        reply_to: String(message.getReplyTo() || ""),
        plain_body: String(message.getPlainBody() || ""),
        html_body: String(message.getBody() || "")
      }
    };
  } catch (err) {
    return { error: "unavailable" };
  }
}
