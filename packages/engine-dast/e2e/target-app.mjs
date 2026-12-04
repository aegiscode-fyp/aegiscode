// A tiny shop used as the DAST test target. NEVER deploy it: in "vulnerable" mode it has
// three planted bugs that ZAP must find (the answer key for the DAST tests):
//   GET /products?search=  SQL injection   (query built by string concatenation)
//   GET /greet?name=       reflected XSS   (input echoed into HTML)
//   GET /files?name=       path traversal  (unchecked file name joined to a folder)
// In "safe" mode the same routes are fixed, and ZAP must find none of the three.
//
// Usage: node target-app.mjs vulnerable|safe [port]    (listens on 127.0.0.1 only)
// No dependencies: uses Node's built-in HTTP server and SQLite (node:sqlite).
import { readFile } from "node:fs/promises";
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

const routes = {
  "/": (_q, res) =>
    page(res, 200, `<h1>Demo shop (${mode})</h1><ul>
      <li><a href="/products?search=apple">Search products</a></li>
      <li><a href="/greet?name=guest">Greeting</a></li>
      <li><a href="/files?name=readme.txt">Read a file</a></li></ul>`),

  "/products": (q, res) => {
    const search = q.get("search") ?? "";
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
  },

  "/greet": (q, res) => {
    const name = q.get("name") ?? "guest";
    page(res, 200, `<h1>Hello ${mode === "vulnerable" ? name : escapeHtml(name)}</h1>`);
  },

  "/files": async (q, res) => {
    const name = q.get("name") ?? "";
    if (mode === "safe" && !ALLOWED_FILES.has(name)) return page(res, 404, "No such file");
    try {
      const text = await readFile(join(FILES_DIR, name), "utf8");
      res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
      res.end(text);
    } catch {
      page(res, 404, "No such file");
    }
  },
};

createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const route = routes[url.pathname];
  if (!route) return page(res, 404, "Not found");
  await route(url.searchParams, res);
}).listen(port, "127.0.0.1", () => console.log(`${mode} demo shop on http://127.0.0.1:${port}`));
