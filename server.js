/**
 * External step end-to-end demo: a tiny local "client website" with no npm dependencies.
 *
 *   GET  /                 chat page (public/index.html, holds the CX AI web chat embed code)
 *   GET  /register         registration form (public/register.html); reads ?cxref= from the link the agent sent
 *   POST /submit           signs a Standard Webhooks event with CX_SIGNING_SECRET and POSTs it to CX_WEBHOOK_URL,
 *                          then shows the result page
 *   GET  /health           { ok, webhookUrlSet, secretSet }
 *
 * The signing secret stays on this server. It must never be sent to the browser.
 * Run: node server.js   (Node 18+; reads ./.env)
 */
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const https = require("node:https");
const path = require("node:path");

const ROOT = __dirname;
loadEnv(path.join(ROOT, ".env"));

const PORT = Number(process.env.PORT || 8443);
const WEBHOOK_URL = (process.env.CX_WEBHOOK_URL || "").trim();
const SECRET = (process.env.CX_SIGNING_SECRET || "").trim();
const CERT = path.join(ROOT, "certs", "cert.pem");
const KEY = path.join(ROOT, "certs", "key.pem");
const USE_HTTPS = process.env.HTTP_ONLY !== "1";

/** Loads KEY=VALUE lines into process.env without overriding values already set. */
function loadEnv(file) {
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
    if (!m || process.env[m[1]] !== undefined) continue;
    process.env[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
}

/** The Standard Webhooks key: the base64 part of a whsec_ secret, else the secret's UTF-8 bytes (same rule as CX AI). */
function signingKey(secret) {
  if (secret.startsWith("whsec_")) {
    const b64 = secret.slice(6);
    if (/^[A-Za-z0-9+/]+={0,2}$/.test(b64) && b64.length % 4 === 0) return Buffer.from(b64, "base64");
  }
  return Buffer.from(secret, "utf8");
}

/** The three Standard Webhooks headers for one event body. */
function signedHeaders(body, msgId = `msg_${crypto.randomUUID().replace(/-/g, "")}`) {
  const ts = String(Math.floor(Date.now() / 1000));
  const mac = crypto.createHmac("sha256", signingKey(SECRET)).update(`${msgId}.${ts}.${body}`).digest("base64");
  return { "content-type": "application/json", "webhook-id": msgId, "webhook-timestamp": ts, "webhook-signature": `v1,${mac}` };
}

/** Posts step.completed / step.failed to CX AI and returns { status, body }. */
async function sendStepEvent(type, ref, data) {
  const body = JSON.stringify({ type, ref, data });
  const headers = signedHeaders(body);
  console.log(`[webhook] POST ${WEBHOOK_URL} type=${type} webhook-id=${headers["webhook-id"]}`);
  const res = await fetch(WEBHOOK_URL, { method: "POST", headers, body });
  const text = await res.text();
  console.log(`[webhook] -> ${res.status} ${text}`);
  return { status: res.status, body: text };
}

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const clip = (s, n = 300) => String(s ?? "").trim().slice(0, n);

const MEANING = {
  202: "Received. The chat has been told and the agent is replying now.",
  200: "Already received earlier (duplicate). Nothing changed.",
  400: "The event body was wrong.",
  401: "Bad signature: check CX_SIGNING_SECRET, CX_WEBHOOK_URL and this computer's clock.",
  404: "Unknown reference: the cxref doesn't belong to this connection.",
  409: "This link was already used, or it expired. Ask the agent for a new link.",
  413: "The event is too large.",
  429: "Too many requests. Wait and try again.",
};

function resultPage(ok, title, detail, status) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title><link rel="stylesheet" href="/style.css"></head><body><main class="card">
<h1 class="${ok ? "ok" : "bad"}">${esc(title)}</h1><p>${esc(detail)}</p>
${status ? `<p class="muted">CX AI answered HTTP ${esc(status)}: ${esc(MEANING[status] || "Unexpected answer; see the server console.")}</p>` : ""}
${ok ? `<p>You can close this tab and go back to the chat.</p>` : ""}</main></body></html>`;
}

function readForm(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (c) => { raw += c; if (raw.length > 16384) { reject(new Error("too large")); req.destroy(); } });
    req.on("end", () => resolve(Object.fromEntries(new URLSearchParams(raw))));
    req.on("error", reject);
  });
}

function send(res, status, body, type = "text/html; charset=utf-8") {
  res.writeHead(status, { "content-type": type, "cache-control": "no-store" });
  res.end(body);
}

function serveFile(res, name, type) {
  fs.readFile(path.join(ROOT, "public", name), (err, buf) => (err ? send(res, 404, "Not found", "text/plain") : send(res, 200, buf, type)));
}

async function handleSubmit(req, res) {
  const f = await readForm(req);
  const ref = clip(f.cxref, 200);
  if (!ref) return send(res, 400, resultPage(false, "Link is missing its reference", "Open this page from the link the chat sent you."));
  if (!WEBHOOK_URL || !SECRET) return send(res, 500, resultPage(false, "Server not configured", "Set CX_WEBHOOK_URL and CX_SIGNING_SECRET in .env, then restart."));

  const failed = f.action === "fail";
  const data = failed
    ? { reason: clip(f.reason) || "Visitor chose not to register" }
    : {
        fullName: clip(f.fullName, 120),
        email: clip(f.email, 200),
        phone: clip(f.phone, 40),
        company: clip(f.company, 120),
        interest: clip(f.interest, 120),
        registrationId: `REG-${Date.now().toString(36).toUpperCase()}`,
      };
  if (!failed && (!data.fullName || !data.email || !data.phone)) {
    return send(res, 400, resultPage(false, "Please fill in name, email and phone", "Go back and complete the required fields."));
  }
  try {
    const out = await sendStepEvent(failed ? "step.failed" : "step.completed", ref, data);
    const ok = out.status === 202 || out.status === 200;
    const title = ok ? (failed ? "Registration cancelled" : "Form submitted successfully") : "We couldn't send your form";
    const detail = ok ? (failed ? "The chat has been told you didn't register." : `Thanks ${data.fullName}. Your registration id is ${data.registrationId}.`) : "Please try again or ask the chat for a new link.";
    send(res, ok ? 200 : 502, resultPage(ok, title, detail, out.status));
  } catch (e) {
    console.error("[webhook] network error:", e.message);
    send(res, 502, resultPage(false, "Couldn't reach CX AI", `Network error: ${e.message}. Check CX_WEBHOOK_URL and your internet connection.`));
  }
}

async function router(req, res) {
  const url = new URL(req.url, "https://localhost");
  try {
    if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) return serveFile(res, "index.html", "text/html; charset=utf-8");
    if (req.method === "GET" && (url.pathname === "/register" || url.pathname === "/register.html")) return serveFile(res, "register.html", "text/html; charset=utf-8");
    if (req.method === "GET" && url.pathname === "/style.css") return serveFile(res, "style.css", "text/css; charset=utf-8");
    if (req.method === "GET" && url.pathname === "/health") return send(res, 200, JSON.stringify({ ok: true, webhookUrlSet: !!WEBHOOK_URL, secretSet: !!SECRET }), "application/json");
    if (req.method === "POST" && url.pathname === "/submit") return await handleSubmit(req, res);
    send(res, 404, "Not found", "text/plain");
  } catch (e) {
    console.error(e);
    send(res, 500, resultPage(false, "Something went wrong", "See the server console."));
  }
}

if (require.main === module) {
  if (!WEBHOOK_URL || !SECRET) console.warn("WARNING: CX_WEBHOOK_URL or CX_SIGNING_SECRET is empty in .env; /submit will fail.");
  if (USE_HTTPS) {
    if (!fs.existsSync(CERT) || !fs.existsSync(KEY)) {
      console.error("No certs/cert.pem + certs/key.pem. Create them (see GUIDE.md step 4) or set HTTP_ONLY=1 behind a tunnel.");
      process.exit(1);
    }
    https.createServer({ cert: fs.readFileSync(CERT), key: fs.readFileSync(KEY) }, router)
      .listen(PORT, () => console.log(`Demo site: https://localhost:${PORT}/   register page: https://localhost:${PORT}/register`));
  } else {
    http.createServer(router).listen(PORT, () => console.log(`Demo site (HTTP, use behind an https tunnel): http://localhost:${PORT}/`));
  }
}

module.exports = { signedHeaders, signingKey };
