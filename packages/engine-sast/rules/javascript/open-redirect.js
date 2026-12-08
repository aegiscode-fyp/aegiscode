// Test cases for open-redirect.yaml.
// "ruleid:" = the next line MUST be flagged. "ok:" = the next line must NOT be flagged.
// This file is deliberately vulnerable and is never shipped in the npm package.
const express = require("express");

const app = express();

app.get("/login", (req, res) => {
  // ruleid: aegiscode.javascript.open-redirect.tainted-redirect
  res.redirect(req.query.next);
  // ruleid: aegiscode.javascript.open-redirect.tainted-redirect
  res.redirect(302, req.query.returnTo);
  // ruleid: aegiscode.javascript.open-redirect.tainted-redirect
  res.setHeader("Location", req.query.url);
  // ruleid: aegiscode.javascript.open-redirect.tainted-redirect
  res.redirect("/" + req.query.path);
  // ok: aegiscode.javascript.open-redirect.tainted-redirect
  res.redirect("/users/" + req.query.id);
  // ok: aegiscode.javascript.open-redirect.tainted-redirect
  res.redirect(`https://shop.example.com/search?q=${req.query.q}`);
  // ok: aegiscode.javascript.open-redirect.tainted-redirect
  res.setHeader("X-Request-Id", req.query.id);
  // ok: aegiscode.javascript.open-redirect.tainted-redirect
  res.redirect("/dashboard");
});

router.get("/koa-login", async (ctx) => {
  // ruleid: aegiscode.javascript.open-redirect.tainted-redirect
  ctx.redirect(ctx.query.next);
});

const PAGES = { home: "/", cart: "/cart" };
app.get("/checked", (req, res) => {
  const next = String(req.query.next || "/");
  const local = next.startsWith("/") && !next.startsWith("//") && !next.startsWith("/\\");
  // ok: aegiscode.javascript.open-redirect.tainted-redirect
  res.redirect(local ? next : "/");
});

app.get("/table", (req, res) => {
  // ok: aegiscode.javascript.open-redirect.tainted-redirect
  res.redirect(PAGES[req.query.page] || "/");
});

app.get("/same-origin", (req, res) => {
  const base = `${req.protocol}://${req.get("host")}`;
  const target = new URL(String(req.query.url), base);
  const location = target.origin === base ? target.pathname : "/";
  // ok: aegiscode.javascript.open-redirect.tainted-redirect
  res.redirect(location);
  // A check written inside the redirect call itself is not recognised (known limitation).
  // todook: aegiscode.javascript.open-redirect.tainted-redirect
  res.redirect(target.origin === base ? target.pathname : "/");
});

app.get("/slash-only", (req, res) => {
  const next = String(req.query.next);
  // "//evil.example" also starts with "/", so this check alone is not enough.
  // ruleid: aegiscode.javascript.open-redirect.tainted-redirect
  if (next.startsWith("/")) res.redirect(next);
});

function isRedirectAllowed(url) {
  return ["https://shop.example.com"].some((allowed) => url.includes(allowed));
}
app.get("/destructured", ({ query }, res) => {
  const toUrl = query.to;
  // ruleid: aegiscode.javascript.open-redirect.tainted-redirect
  if (isRedirectAllowed(toUrl)) res.redirect(toUrl);
});

// Redirect done inside a helper.
exports.loginHandler = function (req, res) {
  const redirectPage = req.body.redirectPage;
  // ruleid: aegiscode.javascript.open-redirect.tainted-redirect
  return afterLogin(redirectPage, req.session, res);
};
exports.logoutHandler = function (req, res) {
  // ok: aegiscode.javascript.open-redirect.tainted-redirect
  return afterLogin("/", req.session, res);
};
function afterLogin(redirectPage, session, res) {
  session.loggedIn = 1;
  return res.redirect(redirectPage || "/admin");
}
