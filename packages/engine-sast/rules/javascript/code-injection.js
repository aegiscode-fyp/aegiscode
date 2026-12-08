// Test cases for code-injection.yaml.
// "ruleid:" = the next line MUST be flagged. "ok:" = the next line must NOT be flagged.
// This file is deliberately vulnerable and is never shipped in the npm package.
const express = require("express");
const vm = require("vm");
const { VM } = require("vm2");

const app = express();

app.post("/calc", (req, res) => {
  // ruleid: aegiscode.javascript.code-injection.tainted-eval, aegiscode.javascript.code-injection.eval-non-literal
  const result = eval(req.body.expression);
  // ruleid: aegiscode.javascript.code-injection.tainted-eval, aegiscode.javascript.code-injection.eval-non-literal
  const fn = new Function("x", "return " + req.body.formula);
  // ruleid: aegiscode.javascript.code-injection.tainted-eval, aegiscode.javascript.code-injection.eval-non-literal
  setTimeout("notify('" + req.query.user + "')", 1000);
  // ok: aegiscode.javascript.code-injection.tainted-eval, aegiscode.javascript.code-injection.eval-non-literal
  setTimeout(() => notify(req.query.user), 1000);
  // ok: aegiscode.javascript.code-injection.tainted-eval
  const data = JSON.parse(req.body.json);
  // ok: aegiscode.javascript.code-injection.tainted-eval, aegiscode.javascript.code-injection.eval-non-literal
  eval("1 + 1");
  res.json({ result, fn, data });
});

app.post("/sandbox", (req, res) => {
  // ruleid: aegiscode.javascript.code-injection.tainted-vm-code, aegiscode.javascript.code-injection.eval-non-literal
  vm.runInNewContext(req.body.code, { console });
  // ruleid: aegiscode.javascript.code-injection.tainted-vm-code, aegiscode.javascript.code-injection.eval-non-literal
  new vm.Script(req.body.code);
  const box = new VM({ timeout: 100 });
  // ruleid: aegiscode.javascript.code-injection.tainted-vm-code
  box.run(req.body.code);
  // ok: aegiscode.javascript.code-injection.tainted-vm-code, aegiscode.javascript.code-injection.eval-non-literal
  vm.runInNewContext("1 + 1");
});

app.get("/plugin", async (req, res) => {
  // ruleid: aegiscode.javascript.code-injection.tainted-dynamic-require
  const plugin = require("./plugins/" + req.query.name);
  // ruleid: aegiscode.javascript.code-injection.tainted-dynamic-require
  const mod = await import(req.query.module);
  // ok: aegiscode.javascript.code-injection.tainted-dynamic-require
  const helper = require("./plugins/helper");
  res.json({ plugin, mod, helper });
});

// ---------------------------------------------------------------------------------------------
// Input sources beyond "req": the taint rules must follow input whatever the code looks like.

// A route callback whose parameters are not called req/res.
app.post("/calc2", (input, output) => {
  // ruleid: aegiscode.javascript.code-injection.tainted-eval, aegiscode.javascript.code-injection.eval-non-literal
  output.json(eval(input.body.expression));
});

// WebSocket and socket.io messages.
wss.on("connection", (socket) => {
  socket.on("message", (msg) => {
    // ruleid: aegiscode.javascript.code-injection.tainted-eval, aegiscode.javascript.code-injection.eval-non-literal
    eval(msg.toString());
  });
  socket.on("chat", (payload) => {
    // ruleid: aegiscode.javascript.code-injection.tainted-eval, aegiscode.javascript.code-injection.eval-non-literal
    eval(payload.code);
  });
});

// Command-line arguments.
// ruleid: aegiscode.javascript.code-injection.tainted-eval, aegiscode.javascript.code-injection.eval-non-literal
eval(process.argv[2]);

// AWS Lambda style handler.
exports.handler = async (event) => {
  // ruleid: aegiscode.javascript.code-injection.tainted-eval, aegiscode.javascript.code-injection.eval-non-literal
  return eval(JSON.parse(event.body).formula);
};

// Next.js App Router route handler.
export async function POST(request) {
  const body = await request.json();
  // ruleid: aegiscode.javascript.code-injection.tainted-eval, aegiscode.javascript.code-injection.eval-non-literal
  return eval(body.formula);
}

// Hapi route handler.
server.route({
  method: "POST",
  path: "/hapi",
  handler: (request, h) => {
    // ruleid: aegiscode.javascript.code-injection.tainted-eval, aegiscode.javascript.code-injection.eval-non-literal
    return eval(request.payload.formula);
  },
});

// ---------------------------------------------------------------------------------------------
// Generic rules: they flag the dangerous call whatever the input source.

function runPlugin(pluginCode) {
  // ruleid: aegiscode.javascript.code-injection.eval-non-literal
  return eval(pluginCode);
}

function loadScript(path) {
  const source = fs.readFileSync(path, "utf8");
  // ruleid: aegiscode.javascript.code-injection.eval-non-literal
  return new vm.Script(source);
}

function fixedEval() {
  // ok: aegiscode.javascript.code-injection.eval-non-literal
  return new Function("a", "b", "return a + b");
}

// ok: aegiscode.javascript.code-injection.eval-non-literal
setTimeout(refresh, 500);

const serialize = require("node-serialize");
function restoreSession(cookieValue) {
  // ruleid: aegiscode.javascript.code-injection.unsafe-deserialization
  return serialize.unserialize(cookieValue);
}
function storeSession(session) {
  // ok: aegiscode.javascript.code-injection.unsafe-deserialization
  return serialize.serialize(session);
}
// ruleid: aegiscode.javascript.code-injection.unsafe-deserialization
const restored = require("node-serialize").unserialize(savedState);
// ok: aegiscode.javascript.code-injection.unsafe-deserialization
const parsed = JSON.parse(savedState);

const ejs = require("ejs");
const Handlebars = require("handlebars");
const _ = require("lodash");
function renderUserTemplate(template, data) {
  // ruleid: aegiscode.javascript.code-injection.template-from-variable
  const html = ejs.render(template, data);
  // ruleid: aegiscode.javascript.code-injection.template-from-variable
  const page = Handlebars.compile(template)(data);
  // ruleid: aegiscode.javascript.code-injection.template-from-variable
  const text = _.template(template)(data);
  return html + page + text;
}
function renderFixedTemplates(data) {
  // ok: aegiscode.javascript.code-injection.template-from-variable
  const html = ejs.render("<h1><%= title %></h1>", data);
  // ok: aegiscode.javascript.code-injection.template-from-variable
  const page = Handlebars.compile(fs.readFileSync("views/page.hbs", "utf8"))(data);
  return html + page;
}


// Expression evaluated inside a helper.
function compute(expression) {
  // ruleid: aegiscode.javascript.code-injection.eval-non-literal
  return eval(expression);
}
app.get("/calc", (req, res) => {
  // ruleid: aegiscode.javascript.code-injection.tainted-eval
  res.json({ result: compute(req.query.expr) });
});

// The whole request body used as the template data.
app.post("/account", (req, res) => {
  const profile = req.body;
  profile.firstname = String(profile.firstname).trim();
  // ruleid: aegiscode.javascript.code-injection.template-options-from-request
  res.render("account.hbs", profile);
});
app.post("/account-picked", (req, res) => {
  // ok: aegiscode.javascript.code-injection.template-options-from-request
  res.render("account.hbs", { firstname: req.body.firstname, email: req.body.email });
});
