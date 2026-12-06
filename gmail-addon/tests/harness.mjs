// Loads the add-on's .js files into a sandbox with recording stubs of the Apps Script services.
// Only node's standard library is used (node:vm, node:test).
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const ADDON_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");
export const FILES = ["Config.js", "Gmail.js", "Client.js", "Cards.js", "Code.js"];

// CardService: every newX() returns a builder that records its calls; build() returns the record.
function builder(kind) {
  const record = { kind, calls: [] };
  const proxy = new Proxy(record, {
    get(target, prop) {
      if (prop === "__record") return record;
      if (prop === "build") return () => record;
      return (...args) => {
        record.calls.push([prop, args.map((a) => (a && a.__record ? a.__record : a))]);
        return proxy;
      };
    },
  });
  return proxy;
}

const cardService = new Proxy({}, {
  get(_, prop) {
    if (String(prop).startsWith("new")) return () => builder(String(prop).slice(3));
    return new Proxy({}, { get: (__, key) => `${String(prop)}.${String(key)}` }); // enums
  },
});

/** Apps Script byte arrays are signed (-128..127). */
export function signedBytes(text) {
  return Array.from(new Int8Array(Buffer.from(text, "utf8")));
}

/**
 * options.properties: script properties
 * options.message: {raw?, rawThrows?, fields?, fieldsThrow?} for the stub Gmail message
 * options.fetch(url, params) -> {code, text}: what UrlFetchApp returns (or throws)
 */
export function loadAddon(options = {}) {
  const counters = { setToken: 0, getMessageById: 0, reads: 0, threadOrSearch: 0, fetches: [] };
  const logs = [];
  const msg = options.message || {};
  const message = {
    getRawContent() { counters.reads++; if (msg.rawThrows) throw new Error("Access denied: mail.google.com"); return msg.raw; },
    getSubject() { counters.reads++; if (msg.fieldsThrow) throw new Error("denied"); return msg.fields.subject; },
    getFrom() { counters.reads++; return msg.fields.from; },
    getReplyTo() { counters.reads++; return msg.fields.reply_to; },
    getPlainBody() { counters.reads++; return msg.fields.plain_body; },
    getBody() { counters.reads++; return msg.fields.html_body; },
    getThread() { counters.threadOrSearch++; throw new Error("thread access is out of scope"); },
  };
  const GmailApp = {
    setCurrentMessageAccessToken(token) { counters.setToken++; counters.token = token; },
    getMessageById(id) { counters.getMessageById++; counters.messageIds = [...(counters.messageIds || []), id]; return message; },
    search() { counters.threadOrSearch++; return []; },
    getInboxThreads() { counters.threadOrSearch++; return []; },
    getThreadById() { counters.threadOrSearch++; return null; },
  };
  const props = options.properties || {};
  const sandbox = {
    CardService: cardService,
    GmailApp,
    PropertiesService: { getScriptProperties: () => ({ getProperty: (k) => (k in props ? props[k] : null) }) },
    Utilities: { newBlob: (text) => ({ getBytes: () => signedBytes(text) }) },
    UrlFetchApp: {
      fetch(url, params) {
        counters.fetches.push({ url, params });
        const answer = options.fetch ? options.fetch(url, params) : { code: 500, text: "" };
        return { getResponseCode: () => answer.code, getContentText: () => answer.text };
      },
    },
    console: { log: (...a) => logs.push(a.join(" ")), error: (...a) => logs.push(a.join(" ")) },
    Date, JSON, Math, Array, String, Number, Object, RegExp, Error,
  };
  vm.createContext(sandbox);
  for (const file of FILES) {
    vm.runInContext(readFileSync(join(ADDON_DIR, file), "utf8"), sandbox, { filename: file });
  }
  return { addon: sandbox, counters, logs };
}

/** All strings anywhere in a card record, for assertions. */
export function cardText(record) {
  const out = [];
  (function walk(v) {
    if (typeof v === "string") out.push(v);
    else if (Array.isArray(v)) v.forEach(walk);
    else if (v && typeof v === "object") Object.values(v).forEach(walk);
  })(record);
  return out.join("\n");
}

/** The first call named `method` anywhere in a card record (depth first). */
export function findCall(record, method) {
  let found = null;
  (function walk(v) {
    if (found || !v || typeof v !== "object") return;
    if (Array.isArray(v)) return v.forEach(walk);
    if (v.calls) for (const [name, args] of v.calls) { if (name === method && !found) found = args; }
    Object.values(v).forEach(walk);
  })(record);
  return found;
}

export function readSample(name) {
  return readFileSync(join(ADDON_DIR, "..", "tests", "samples", name), "utf8");
}

export function readManifest() {
  return JSON.parse(readFileSync(join(ADDON_DIR, "appsscript.json"), "utf8"));
}
