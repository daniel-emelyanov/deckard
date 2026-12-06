// End-to-end on this machine: the real add-on code (stubbed Gmail event, real synthetic .eml) talks to a
// real Deckard server started here. The only thing simulated is TLS: https://deckard.test is mapped
// to http://127.0.0.1:<port>. Skipped if the project's Python venv is missing.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { cardText, findCall, loadAddon, readSample } from "./harness.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const PYTHON = process.env.DECKARD_PYTHON ||
  [join(ROOT, ".venv", "Scripts", "python.exe"), join(ROOT, ".venv", "bin", "python")].find(existsSync);
const PORT = 8765 + Math.floor(Math.random() * 200);
const LOCAL = `http://127.0.0.1:${PORT}`;
const ORIGIN = "https://deckard.test";
const OWNER_KEY = "e2e-owner-key-0123456789abcdef";
const ADDON_KEY = "e2e-addon-key-0123456789abcdef";
const EVENT = { gmail: { messageId: "m-1", accessToken: "gmail-token-SECRET" }, parameters: { messageId: "m-1" } };

let server, dir;

// UrlFetchApp is synchronous, so the stub runs one real HTTP request in a child node process.
const CHILD = `
const [url, contentType, authorization] = process.argv.slice(1);
const chunks = []; process.stdin.on("data", (c) => chunks.push(c)); process.stdin.on("end", async () => {
  const r = await fetch(url, { method: "POST", redirect: "manual", body: Buffer.concat(chunks),
                               headers: { "Content-Type": contentType, Authorization: authorization } });
  process.stdout.write(JSON.stringify({ code: r.status, text: await r.text() }));
});`;

function realFetch(url, params) {
  assert.ok(url.startsWith(ORIGIN + "/"), "add-on fetched an unexpected destination");
  assert.equal(params.followRedirects, false);
  const out = execFileSync(process.execPath, ["-e", CHILD, url.replace(ORIGIN, LOCAL), params.contentType,
                                              params.headers.Authorization],
                           { input: Buffer.from(new Int8Array(params.payload).buffer) });
  return JSON.parse(out.toString("utf8"));
}

function scanInGmail(sample, key = ADDON_KEY) {
  const { addon } = loadAddon({
    properties: { DECKARD_ORIGIN: ORIGIN, DECKARD_ADDON_KEY: key },
    message: { raw: readSample(sample) },
    fetch: realFetch,
  });
  const card = findCall(addon.onScanClick(EVENT), "updateCard")[0];
  return { card, text: cardText(card), link: (findCall(card, "setUrl") || [])[0] };
}

before(async () => {
  if (!PYTHON) return;
  dir = mkdtempSync(join(tmpdir(), "deckard-e2e-"));
  server = spawn(PYTHON, ["-m", "uvicorn", "deckard.web:app", "--port", String(PORT), "--log-level", "warning"], {
    cwd: ROOT, stdio: "ignore",
    env: { ...process.env, DECKARD_DB_PATH: join(dir, "e2e.db"), DECKARD_OWNER_KEY: OWNER_KEY,
           DECKARD_ADDON_KEY: ADDON_KEY, DECKARD_COOKIE_SECURE: "0" },
  });
  for (let i = 0; i < 100; i++) {
    try { if ((await fetch(`${LOCAL}/health`)).ok) return; } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("Deckard did not start");
});

after(() => {
  if (server) server.kill();
  if (dir) try { rmSync(dir, { recursive: true, force: true }); } catch { /* db file may still be locked */ }
});

test("Gmail click -> card -> report link -> sign-in -> exact report -> owner history", { skip: !PYTHON }, async () => {
  const suspicious = scanInGmail("phishing.eml");
  assert.match(suspicious.text, /Phishing/);
  assert.match(suspicious.text, /score 46\/100/); // same score the web upload gives this sample
  const scanId = suspicious.link.split("/report/")[1];
  assert.equal(suspicious.link, `${ORIGIN}/report/${scanId}`);
  const reportUrl = suspicious.link.replace(ORIGIN, LOCAL);

  // The browser opens the link without a session: sent to sign-in, then back to this exact report.
  const first = await fetch(reportUrl, { redirect: "manual" });
  assert.equal(first.status, 303);
  assert.equal(first.headers.get("location"), `/login?next=/report/${scanId}`);
  const login = await fetch(`${LOCAL}/login`, {
    method: "POST", redirect: "manual",
    body: new URLSearchParams({ key: OWNER_KEY, next: `/report/${scanId}` }),
  });
  assert.equal(login.status, 303);
  assert.equal(login.headers.get("location"), `/report/${scanId}`);
  const cookie = login.headers.get("set-cookie").split(";")[0];
  const report = await fetch(reportUrl, { headers: { cookie } });
  const html = await report.text();
  assert.equal(report.status, 200);
  assert.ok(html.includes(`scan ${scanId}`) && html.includes('stroke-dasharray="46 100"'));

  const benign = scanInGmail("benign.eml");
  assert.match(benign.text, /Likely legitimate/);

  const mine = (await (await fetch(`${LOCAL}/api/history`, { headers: { cookie } })).json()).scans;
  assert.deepEqual(mine.map((s) => s.scan_id).slice(0, 2), [benign.link.split("/report/")[1], scanId]);
  assert.ok(mine.every((s) => s.source === "gmail"));
  const anonymous = (await (await fetch(`${LOCAL}/api/history`)).json()).scans;
  assert.equal(anonymous.length, 0, "Gmail scans must not appear in the anonymous history");
});

test("a wrong add-on key gets the rejected card and nothing is stored", { skip: !PYTHON }, async () => {
  const { text, link } = scanInGmail("phishing.eml", "not-the-right-key-0123456789");
  assert.match(text, /Access rejected/);
  assert.equal(link, undefined);
  const login = await fetch(`${LOCAL}/login`, { method: "POST", redirect: "manual",
                                               body: new URLSearchParams({ key: OWNER_KEY }) });
  const cookie = login.headers.get("set-cookie").split(";")[0];
  const mine = (await (await fetch(`${LOCAL}/api/history`, { headers: { cookie } })).json()).scans;
  assert.equal(mine.length, 2, "only the two accepted scans from the first test");
});

test("existing anonymous .eml / .txt uploads still work", { skip: !PYTHON }, async () => {
  for (const [name, type] of [["phishing.eml", "message/rfc822"], ["plain.txt", "text/plain"]]) {
    const form = new FormData();
    form.append("file", new Blob([readSample(name)], { type }), name);
    const r = await fetch(`${LOCAL}/api/scan`, { method: "POST", body: form });
    assert.equal(r.status, 200);
    assert.equal((await r.json()).report.analysis_summary.total_rules, 48);
  }
});
