// Deckard Gmail add-on: configuration. Values live in Script properties, never in the code.
//   DECKARD_ORIGIN     https://your-deckard-host   (https, host only, no path)
//   DECKARD_ADDON_KEY  same value as the server's DECKARD_ADDON_KEY (16+ characters)
//   DECKARD_ICON_URL   optional https URL of the card icon (default: <origin>/static/deckard_icon.png)
// The manifest's urlFetchWhitelist and openLinkUrlPrefixes must name the same origin, so even a
// wrong property cannot send mail anywhere else.

var MAX_MESSAGE_BYTES = 1048576; // the server's max_upload_bytes; the server checks again
var MIN_KEY_LENGTH = 16;
var ORIGIN_PATTERN = /^https:\/\/[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::\d{1,5})?$/;
var SCAN_PATH = "/api/gmail/scan";
var REPORT_PATH = "/report/";

/** Returns {origin, key, iconUrl} or null if anything required is missing or unsafe. */
function readConfig() {
  var props = PropertiesService.getScriptProperties();
  var origin = String(props.getProperty("DECKARD_ORIGIN") || "").trim();
  var key = String(props.getProperty("DECKARD_ADDON_KEY") || "");
  if (!ORIGIN_PATTERN.test(origin) || key.length < MIN_KEY_LENGTH) {
    return null;
  }
  var icon = String(props.getProperty("DECKARD_ICON_URL") || "").trim();
  if (!/^https:\/\/[^\s"'<>]+$/.test(icon)) {
    icon = origin + "/static/deckard_icon.png";
  }
  return { origin: origin, key: key, iconUrl: icon };
}
