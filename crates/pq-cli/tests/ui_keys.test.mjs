// Runs the real script from index.html against a small DOM stub.
// Run with: node --test crates/pq-cli/tests/ui_keys.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const html = readFileSync(new URL("../assets/index.html", import.meta.url), "utf8");
const script = html.slice(html.lastIndexOf("<script>") + 8, html.lastIndexOf("</script>"));

function loadPage() {
  const page = { elements: [], texts: [], failing: false, downloads: [], listeners: {}, byId: {}, confirmAnswer: true, confirms: 0, findings: [] };
  const el = () => {
    const children = {};
    const e = {
      style: {}, value: "", listeners: {},
      classList: { add() {}, remove() {}, toggle() {} },
      append() {}, appendChild() {}, remove() {},
      addEventListener(type, fn) { e.listeners[type] = fn; },
      removeAttribute() {},
      querySelector: s => (children[s] ||= el()),
      click() { if (e.download) page.downloads.push({ name: e.download, text: page.lastBlob }); },
    };
    // Record every text ever shown, including ones that are replaced later.
    for (const prop of ["textContent", "innerHTML", "placeholder"]) {
      let current;
      Object.defineProperty(e, prop, {
        get: () => current,
        set: v => { current = v; page.texts.push(String(v)); },
      });
    }
    page.elements.push(e);
    return e;
  };
  const document = {
    documentElement: {}, createElement: el, querySelectorAll: () => [], body: el(),
    getElementById: id => (page.byId[id] ||= el()),
  };
  const window = { addEventListener: (type, fn) => { page.listeners[type] = fn; } };
  class Blob { constructor([bytes]) { page.lastBlob = Buffer.from(bytes).toString(); } }
  const navigator = { clipboard: { writeText() {} } };
  const URL = { createObjectURL: () => "blob:", revokeObjectURL() {} };
  let n = 0;
  const responses = {
    "/api/keygen": () => ({ fingerprint: `FP${++n}`, secret_key_json: `SECRET${n}`, public_key_json: `PUBLIC${n}` }),
    "/api/encrypt": body => ({ output_filename: "a.pqv", output_b64: btoa(`sealed-to-${body.recipient_pqpub_json}`) }),
    "/api/inspect": () => ({ suite: page.suite || "argon2id-aes256gcm", recipient_fingerprint: "FP", sha256: "0".repeat(64) }),
    "/api/decrypt": () => ({ filename: "a", data_b64: "", size_bytes: 1 }),
    "/api/secret-encrypt": () => ({ armor: "ARMOR" }),
    "/api/secret-decrypt": () => ({ suite: "s", secret: "SECRET TEXT" }),
    "/api/guard/check": () => ({ findings: page.findings, checked_processes: page.processes ?? 3, risk_level: "clean" }),
    "/api/guard/scan-email": () => ({ findings: page.findings, risk_score: 9, risk_level: page.riskLevel || "high", from: "x" }),
    "/api/migrate": body => ({ output_b64: btoa(`sealed-to-${body.to_recipient_pqpub_json}`) }),
  };
  const fetch = async (path, init) => page.failing ? { ok: false, json: async () => ({ error: "boom" }) } : ({
    ok: true, json: async () => (responses[path] || (() => ({})))(JSON.parse(init.body)),
  });
  class FileReader { readAsArrayBuffer() { this.result = new ArrayBuffer(1); this.onload(); } }
  const api = new Function(
    "document", "window", "Blob", "URL", "fetch", "FileReader", "requestAnimationFrame", "confirm", "navigator",
    `${script}; return { setLang, I18N, runKeygenFlow, openGuidedEncryptCard, openGuidedDecryptCard, openGuidedWalletCard, openGuidedEmailCard, runHostGuardFlow, runEmailScan };`,
  )(document, window, Blob, URL, fetch, FileReader, fn => fn(), () => { page.confirms++; return page.confirmAnswer; }, navigator);
  return Object.assign(page, api);
}

const settle = () => new Promise(r => setTimeout(r, 80));
const button = (page, text) => page.elements.findLast(e => (e.textContent || "").includes(text) && e.onclick);

async function sealFile(page) {
  page.openGuidedEncryptCard("hybrid");
  const card = page.elements.find(e => e.className === "step-card");
  const input = card.querySelector(".f-in");
  input.files = [{ name: "a" }];
  input.listeners.change();
  button(page, "Encrypt Now").onclick();
  await settle();
  return { file: button(page, "a.pqv"), key: button(page, "secret_key.pqkey") };
}

async function migrateFile(page) {
  page.openGuidedDecryptCard();
  const card = page.elements.find(e => e.className === "step-card");
  const input = card.querySelector(".f-in");
  input.files = [{ name: "old" }];
  input.listeners.change();
  await settle();
  card.querySelector(".d-pass").value = "password1";
  button(page, "Switch to a key file").onclick();
  await settle();
  return { file: button(page, ".upgraded.pqv"), key: button(page, "secret_key.pqkey") };
}

test("keygen card keeps its own key after another key is generated", async () => {
  const page = loadPage();
  await page.runKeygenFlow("first");
  const first = button(page, "secret_key.pqkey");
  await page.runKeygenFlow("second");
  first.onclick();
  assert.equal(page.downloads.at(-1).text, "SECRET1");
  assert.match(page.downloads.at(-1).name, /FP1/);
});

for (const [name, seal] of [["encrypt", sealFile], ["migrate", migrateFile]]) {
  test(`${name}: sealed file is withheld until its own secret key is saved`, async () => {
    const page = loadPage();
    const { file, key } = await seal(page);
    await page.runKeygenFlow("another key");

    file.onclick();
    assert.equal(page.downloads.length, 0);
    key.onclick();
    assert.equal(page.downloads.at(-1).text, "SECRET1");
    file.onclick();
    assert.equal(page.downloads.at(-1).text, "sealed-to-PUBLIC1");
  });
}

test("leaving or clearing warns only while a secret key is unsaved", async () => {
  const page = loadPage();
  const leave = () => {
    let warned = false;
    page.listeners.beforeunload({ preventDefault() { warned = true; } });
    return warned;
  };
  assert.equal(leave(), false);
  await page.runKeygenFlow("key");
  assert.equal(leave(), true);
  page.confirmAnswer = false;
  page.byId["btn-clear"].onclick();
  assert.equal(page.confirms, 1);

  button(page, "secret_key.pqkey").onclick();
  assert.equal(leave(), false);
  page.byId["btn-clear"].onclick();
  assert.equal(page.confirms, 1);
});

const TURKISH = /[çğışöüÇĞİŞÖÜ]|\b(Dosya|Hata|Boyut|Algoritma|Kopyala|Parola|Oturum\w*|Yerel|SAKLA|anahtar\w*)\b/;

test("every translated element has text in both languages", () => {
  const { I18N } = loadPage();
  const body = html.slice(html.indexOf("<body"), html.lastIndexOf("<script>"));
  const keys = [...body.matchAll(/data-i18n="(\w+)"/g)].map(m => m[1]);
  assert.ok(keys.length > 10);
  assert.deepEqual(Object.keys(I18N.en).sort(), Object.keys(I18N.tr).sort());
  for (const key of keys) assert.ok(I18N.en[key], key);
  for (const text of Object.values(I18N.en)) assert.doesNotMatch(text, TURKISH);
  // The page opens in English, before any script runs.
  assert.match(html, /<html lang="en">/);
  assert.doesNotMatch(body, TURKISH);
});

test("folders and files over 64 MiB are refused with an explanation", () => {
  const page = loadPage();
  page.setLang("en");
  page.openGuidedEncryptCard("password");
  const card = page.elements.find(e => e.className === "step-card");
  const [input, drop, title] = [".f-in", ".f-drop", ".f-title"].map(s => card.querySelector(s));
  const MiB = 1024 * 1024;
  const pick = (name, size) => { input.files = [{ name, size }]; input.listeners.change(); };
  const dropItem = isDirectory => drop.listeners.drop({
    preventDefault() {}, stopPropagation() {},
    dataTransfer: { items: [{ webkitGetAsEntry: () => ({ isDirectory }) }], files: [{ name: "dropped", size: 96 }] },
  });

  pick("big.zip", 64 * MiB + 1);
  assert.match(page.texts.at(-1), /larger than 64 MiB/);
  dropItem(true);
  assert.match(page.texts.at(-1), /This is a folder/);
  assert.equal(title.textContent, undefined);

  dropItem(false);
  assert.match(title.textContent, /dropped/);
  pick("ok.zip", 64 * MiB);
  assert.match(title.textContent, /ok\.zip/);
  pick("ok.zip.pqv", 64 * MiB + 500);
  assert.match(title.textContent, /ok\.zip\.pqv/);
});

test("a scan that finds nothing is not presented as safe", async () => {
  for (const lang of ["tr", "en"]) {
    const page = loadPage();
    page.setLang(lang);
    page.texts.length = 0;
    page.riskLevel = "clean";
    await page.runHostGuardFlow();
    await page.runEmailScan("x");
    const shown = page.texts.join("\n").replace(/<[^>]*>/g, " ");
    assert.match(shown, lang === "tr" ? /BULGU YOK/ : /NOTHING FOUND/);
    assert.doesNotMatch(shown, /clean|temiz/i);
    assert.doesNotMatch(shown, /listelenemedi|could not be listed/);

    page.processes = 0;
    page.texts.length = 0;
    await page.runHostGuardFlow();
    assert.match(page.texts.join(" "), /listelenemedi|could not be listed/);
  }
});

test("no Turkish text appears unless it is chosen", async () => {
  // Presses every button on every card, first with working answers and then with errors.
  for (const failing of [false, true]) {
    for (const suite of ["argon2id-aes256gcm", "x25519-mlkem768-aes256gcm"]) {
      const page = loadPage();
      page.texts.length = 0;
      const press = async root => { root.onclick?.(); await settle(); };
      const pick = async card => {
        const input = card.querySelector(".f-in");
        input.files = [{ name: "a" }];
        await input.listeners.change();
        await settle();
      };
      const newCard = open => { const from = page.elements.length; open(); return page.elements.slice(from).find(e => e.className === "step-card"); };
      const pressNew = async from => {
        for (const e of page.elements.slice(from)) if (e.onclick) await press(e);
      };

      await page.runKeygenFlow("key ready");
      for (const mode of ["hybrid", "password"]) {
        const card = newCard(() => page.openGuidedEncryptCard(mode));
        await press(button(page, "Encrypt Now"));
        await pick(card);
        await press(button(page, "Encrypt Now"));
        card.querySelector(".p-in").value = "password1";
        page.failing = failing;
        await press(button(page, "Encrypt Now"));
        page.failing = false;
      }

      page.suite = suite;
      const open = newCard(() => page.openGuidedDecryptCard());
      page.failing = failing;
      await pick(open);
      page.failing = false;
      await pick(open);
      open.querySelector(".d-pass").value = "password1";
      page.failing = failing;
      await press(button(page, "Decrypt File"));
      if (suite.startsWith("argon2id")) await press(button(page, "Switch to a key file"));
      page.failing = false;

      const wallet = newCard(() => page.openGuidedWalletCard());
      wallet.querySelector(".w-sec").value = "secret";
      wallet.querySelector(".w-pass").value = "password1";
      page.failing = failing;
      const before = page.elements.length;
      await press(wallet.querySelector(".w-btn-enc"));
      await press(wallet.querySelector(".w-btn-dec"));
      page.failing = false;
      await pressNew(before);

      page.openGuidedEmailCard();
      for (page.findings of [[], [{ severity: "high", title: "t", detail: "d" }]]) {
        await page.runHostGuardFlow();
        await page.runEmailScan("x");
      }
      page.byId["btn-clear"].onclick();

      assert.ok(page.texts.length > 60);
      for (const text of page.texts) assert.doesNotMatch(text, TURKISH);
    }
  }
});
