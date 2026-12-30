// Runs the real script from index.html against a small DOM stub.
// Run with: node --test crates/pq-cli/tests/ui_keys.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const html = readFileSync(new URL("../assets/index.html", import.meta.url), "utf8");
const script = html.slice(html.lastIndexOf("<script>") + 8, html.lastIndexOf("</script>"));

function loadPage() {
  const page = { elements: [], downloads: [], listeners: {}, byId: {}, confirmAnswer: true, confirms: 0 };
  const el = () => {
    const children = {};
    const e = {
      style: {}, value: "", listeners: {},
      classList: { add() {}, remove() {}, toggle() {} },
      append() {}, appendChild() {}, remove() {},
      addEventListener(type, fn) { e.listeners[type] = fn; },
      querySelector: s => (children[s] ||= el()),
      click() { if (e.download) page.downloads.push({ name: e.download, text: page.lastBlob }); },
    };
    page.elements.push(e);
    return e;
  };
  const document = {
    createElement: el, querySelectorAll: () => [], body: el(),
    getElementById: id => (page.byId[id] ||= el()),
  };
  const window = { addEventListener: (type, fn) => { page.listeners[type] = fn; } };
  class Blob { constructor([bytes]) { page.lastBlob = Buffer.from(bytes).toString(); } }
  const URL = { createObjectURL: () => "blob:", revokeObjectURL() {} };
  let n = 0;
  const responses = {
    "/api/keygen": () => ({ fingerprint: `FP${++n}`, secret_key_json: `SECRET${n}`, public_key_json: `PUBLIC${n}` }),
    "/api/encrypt": body => ({ output_filename: "a.pqv", output_b64: btoa(`sealed-to-${body.recipient_pqpub_json}`) }),
    "/api/inspect": () => ({ suite: "argon2id-aes256gcm", sha256: "0".repeat(64) }),
    "/api/migrate": body => ({ output_b64: btoa(`sealed-to-${body.to_recipient_pqpub_json}`) }),
  };
  const fetch = async (path, init) => ({
    ok: true, json: async () => (responses[path] || (() => ({})))(JSON.parse(init.body)),
  });
  class FileReader { readAsArrayBuffer() { this.result = new ArrayBuffer(1); this.onload(); } }
  const api = new Function(
    "document", "window", "Blob", "URL", "fetch", "FileReader", "requestAnimationFrame", "confirm",
    `${script}; return { runKeygenFlow, openGuidedEncryptCard, openGuidedDecryptCard };`,
  )(document, window, Blob, URL, fetch, FileReader, fn => fn(), () => { page.confirms++; return page.confirmAnswer; });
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
  button(page, "Şifrele ve Hazırla").onclick();
  await settle();
  return { file: button(page, "a.pqv"), key: button(page, "gizli_anahtarim.pqkey") };
}

async function migrateFile(page) {
  page.openGuidedDecryptCard();
  const card = page.elements.find(e => e.className === "step-card");
  const input = card.querySelector(".f-in");
  input.files = [{ name: "old" }];
  input.listeners.change();
  await settle();
  card.querySelector(".d-pass").value = "password1";
  button(page, "Migrate").onclick();
  await settle();
  return { file: button(page, ".upgraded.pqv"), key: button(page, "gizli_anahtarim.pqkey") };
}

test("keygen card keeps its own key after another key is generated", async () => {
  const page = loadPage();
  await page.runKeygenFlow("first");
  const first = button(page, "gizli_anahtarim.pqkey");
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

  button(page, "gizli_anahtarim.pqkey").onclick();
  assert.equal(leave(), false);
  page.byId["btn-clear"].onclick();
  assert.equal(page.confirms, 1);
});
