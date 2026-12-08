// Test cases for ssrf.yaml.
// "ruleid:" = the next line MUST be flagged. "ok:" = the next line must NOT be flagged.
// This file is deliberately vulnerable and is never shipped in the npm package.
const express = require("express");
const axios = require("axios");
const http = require("http");

const app = express();

app.get("/preview", async (req, res) => {
  // ruleid: aegiscode.javascript.ssrf.tainted-request-url
  const page = await fetch(req.query.url);
  // ruleid: aegiscode.javascript.ssrf.tainted-request-url
  const img = await axios.get(req.body.imageUrl, { responseType: "arraybuffer" });
  // ruleid: aegiscode.javascript.ssrf.tainted-request-url
  await axios({ method: "post", url: req.body.webhook, data: {} });
  // ruleid: aegiscode.javascript.ssrf.tainted-request-url
  http.get("http://" + req.query.host + "/status");
  // ok: aegiscode.javascript.ssrf.tainted-request-url
  await axios.get("https://api.github.com/users/" + req.query.user);
  // ok: aegiscode.javascript.ssrf.tainted-request-url
  await fetch(`https://api.example.com/items/${req.params.id}`);
  // ok: aegiscode.javascript.ssrf.tainted-request-url
  await fetch("https://api.example.com/health");
  res.json({ page, img });
});

app.get("/proxy", (req, res) => {
  // ruleid: aegiscode.javascript.ssrf.tainted-request-host
  http.request({ hostname: req.query.target, path: "/", method: "GET" });
  // ruleid: aegiscode.javascript.ssrf.tainted-request-host
  const client = axios.create({ baseURL: req.body.api });
  // ruleid: aegiscode.javascript.ssrf.tainted-request-host
  const url = new URL("/v1/data", req.query.base);
  // ok: aegiscode.javascript.ssrf.tainted-request-host
  http.request({ hostname: "api.internal", path: "/" + req.query.page });
  // ok: aegiscode.javascript.ssrf.tainted-request-host
  const fixed = axios.create({ baseURL: process.env.API_URL });
  res.json({ client, url, fixed });
});

// Requests guarded by a host allow-list, or with a URL chosen from a constant table.
const ALLOWED_HOSTS = new Set(["api.github.com"]);
const SERVICES = new Map([["status", "https://status.example.com/health"]]);
app.get("/checked", async (req, res) => {
  const target = new URL(String(req.query.url));
  if (target.protocol !== "https:" || !ALLOWED_HOSTS.has(target.hostname)) return res.status(400).end();
  // ok: aegiscode.javascript.ssrf.tainted-request-url
  await fetch(target.href);
  // ok: aegiscode.javascript.ssrf.tainted-request-url
  await axios.get(SERVICES.get(req.query.service));
  const other = new URL(String(req.query.other));
  if (!other.hostname.endsWith(".example.com")) return res.status(400).end();
  // ok: aegiscode.javascript.ssrf.tainted-request-url
  await fetch(other.href);
  res.end();
});

app.get("/unchecked", async (req, res) => {
  const target = new URL(String(req.query.url));
  const checked = new URL("https://api.github.com/");
  if (!ALLOWED_HOSTS.has(checked.hostname)) return res.status(400).end();
  // ruleid: aegiscode.javascript.ssrf.tainted-request-url
  await fetch(target.href);
  res.end();
});

// A handler that destructures the request
app.get("/destructured", async ({ query }, res) => {
  // ruleid: aegiscode.javascript.ssrf.tainted-request-url
  await fetch(query.url);
  res.end();
});

// Request data passed to a helper that makes the request.
async function proxyFetch(url) {
  return fetch(url, { signal: AbortSignal.timeout(3000) });
}
app.post("/preview", async (req, res) => {
  // ruleid: aegiscode.javascript.ssrf.tainted-request-url
  const r = await proxyFetch(req.body.url);
  // ok: aegiscode.javascript.ssrf.tainted-request-url
  const s = await proxyFetch("https://status.example.com/health");
  res.json({ a: r.status, b: s.status });
});
app.get("/avatar", (req, res) => {
  // A helper declared further down (function hoisting).
  // ruleid: aegiscode.javascript.ssrf.tainted-request-url
  loadAvatar(req.query.src);
  res.end();
});
function loadAvatar(src) {
  return axios.get(src);
}
