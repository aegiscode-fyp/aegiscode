// A tiny shop used as the DAST test target. NEVER deploy it: in "vulnerable" mode it has
// three planted bugs that ZAP must find (the answer key for the DAST tests):
//   GET /products?search=  SQL injection   (query built by string concatenation)
//   GET /greet?name=       reflected XSS   (input echoed into HTML)
//   GET /files?name=       path traversal  (unchecked file name joined to a folder)
// In "safe" mode the same routes are fixed, and ZAP must find none of the three.
// The handlers are written like Express handlers (app.get(path, (req, res) => ...), req.query),
// so the SAST rules find the same three bugs in this file and the correlation engine can
// merge each SAST finding with ZAP's finding on the same route.
//
// Usage: node target-app.mjs vulnerable|safe [port]    (listens on 127.0.0.1 only)
// No dependencies: uses Node's built-in HTTP server and SQLite (node:sqlite).
import fs from "node:fs/promises";
import { createServer } from "node:http";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

const mode = process.argv[2];
const port = Number(process.argv[3] ?? (mode === "safe" ? 3101 : 3100));
if (mode !== "vulnerable" && mode !== "safe") {
  console.error("Usage: node target-app.mjs vulnerable|safe [port]");
  process.exit(2);
}

const FILES_DIR = join(import.meta.dirname, "files");
const ALLOWED_FILES = new Set(["readme.txt", "hours.txt"]);

const db = new DatabaseSync(":memory:");
db.exec("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL)");
for (const [name, price] of [["apple", 0.5], ["banana", 0.25], ["cherry", 3]]) {
  db.prepare("INSERT INTO products (name, price) VALUES (?, ?)").run(name, price);
}

const escapeHtml = (text) =>
  text.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

function page(res, status, body) {
  res.writeHead(status, { "Content-Type": "text/html; charset=utf-8" });
  res.end(`<!doctype html><html><head><title>Demo shop</title></head><body>${body}</body></html>`);
}

// A minimal Express-style router, so the app needs no npm install.
const handlers = new Map();
const app = { get: (path, handler) => handlers.set(path, handler) };

app.get("/", (req, res) =>
  page(res, 200, `<h1>Demo shop (${mode})</h1><ul>
    <li><a href="/products?search=apple">Search products</a></li>
    <li><a href="/greet?name=guest">Greeting</a></li>
    <li><a href="/files?name=readme.txt">Read a file</a></li></ul>`),
);

app.get("/products", (req, res) => {
  const search = req.query.search ?? "";
  try {
    const rows =
      mode === "vulnerable"
        ? db.prepare(`SELECT name, price FROM products WHERE name LIKE '%${search}%'`).all()
        : db.prepare("SELECT name, price FROM products WHERE name LIKE ?").all(`%${search}%`);
    page(res, 200, `<ul>${rows.map((r) => `<li>${escapeHtml(String(r.name))}: ${r.price}</li>`).join("")}</ul>`);
  } catch (error) {
    // The vulnerable app leaks the database error, like many real apps do.
    page(res, 500, mode === "vulnerable" ? `<pre>SQLITE_ERROR: ${escapeHtml(error.message)}</pre>` : "Error");
  }
});

app.get("/greet", (req, res) => {
  const name = req.query.name ?? "guest";
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  res.end(`<!doctype html><html><body><h1>Hello ${mode === "vulnerable" ? name : escapeHtml(name)}</h1></body></html>`);
});

app.get("/files", async (req, res) => {
  const name = req.query.name ?? "";
  if (mode === "safe" && !ALLOWED_FILES.has(name)) return page(res, 404, "No such file");
  try {
    const text = await fs.readFile(join(FILES_DIR, name), "utf8");
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
    res.end(text);
  } catch {
    page(res, 404, "No such file");
  }
});

createServer(async (request, res) => {
  const url = new URL(request.url ?? "/", "http://localhost");
  const handler = handlers.get(url.pathname);
  if (!handler) return page(res, 404, "Not found");
  await handler({ query: Object.fromEntries(url.searchParams) }, res);
}).listen(port, "127.0.0.1", () => console.log(`${mode} demo shop on http://127.0.0.1:${port}`));
