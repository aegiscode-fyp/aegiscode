// Test cases for path-traversal.yaml.
// "ruleid:" = the next line MUST be flagged. "ok:" = the next line must NOT be flagged.
// This file is deliberately vulnerable and is never shipped in the npm package.
const express = require("express");
const fs = require("node:fs");
const fsp = require("fs/promises");
const path = require("path");
const AdmZip = require("adm-zip");

const app = express();
const BASE = path.join(__dirname, "files");

app.get("/read", async (req, res) => {
  // ruleid: aegiscode.javascript.path-traversal.tainted-fs-path
  const text = fs.readFileSync(path.join(BASE, req.query.file), "utf8");
  // ruleid: aegiscode.javascript.path-traversal.tainted-fs-path
  await fsp.writeFile("uploads/" + req.body.name, req.body.content);
  // ruleid: aegiscode.javascript.path-traversal.tainted-fs-path
  fs.promises.unlink(req.params.file);
  // ok: aegiscode.javascript.path-traversal.tainted-fs-path
  fs.readFileSync(path.join(BASE, path.basename(req.query.file)));
  // ok: aegiscode.javascript.path-traversal.tainted-fs-path
  fs.readFileSync(path.join(BASE, "index.html"));
  res.send(text);
});

app.get("/download", (req, res) => {
  // ruleid: aegiscode.javascript.path-traversal.tainted-send-file
  res.sendFile(path.join(BASE, req.query.file));
  // ruleid: aegiscode.javascript.path-traversal.tainted-send-file
  res.download(`${BASE}/${req.params.name}`);
  // ok: aegiscode.javascript.path-traversal.tainted-send-file
  res.sendFile(req.query.file, { root: BASE });
  // ok: aegiscode.javascript.path-traversal.tainted-send-file
  res.sendFile(path.join(BASE, "report.pdf"));
});

function extract(zipPath, outDir) {
  const zip = new AdmZip(zipPath);
  for (const entry of zip.getEntries()) {
    // ruleid: aegiscode.javascript.path-traversal.zip-slip
    const target = path.join(outDir, entry.entryName);
    fs.writeFileSync(target, entry.getData());
  }
}

function safeExtract(zipPath, outDir) {
  const zip = new AdmZip(zipPath);
  for (const entry of zip.getEntries()) {
    // ok: aegiscode.javascript.path-traversal.zip-slip
    const target = path.resolve(outDir, entry.entryName);
    if (!target.startsWith(path.resolve(outDir) + path.sep)) continue;
    fs.writeFileSync(target, entry.getData());
  }
}

// Paths that are resolved and checked against the base folder, or reduced to a slug.
app.get("/contained", (req, res) => {
  const target = path.resolve(BASE, String(req.query.file));
  if (!target.startsWith(BASE + path.sep)) return res.status(400).end();
  // ok: aegiscode.javascript.path-traversal.tainted-fs-path
  res.send(fs.readFileSync(target));
});

app.post("/notes", (req, res) => {
  const slug = String(req.body.title).toLowerCase().replace(/[^a-z0-9-]+/g, "-");
  // ok: aegiscode.javascript.path-traversal.tainted-fs-path
  fs.writeFileSync(path.join(BASE, slug + ".txt"), String(req.body.text));
  const stripped = String(req.body.title).replace(/\.\.\//g, "");
  // Removing "../" once leaves "....//" as "../", so this is not a fix.
  // ruleid: aegiscode.javascript.path-traversal.tainted-fs-path
  fs.writeFileSync(path.join(BASE, stripped), String(req.body.text));
  res.end();
});

app.get("/keys/:file", ({ params }, res) => {
  const file = params.file;
  if (!file.includes("/")) {
    // ok: aegiscode.javascript.path-traversal.tainted-send-file
    res.sendFile(path.resolve("keys/", file));
  }
  // ruleid: aegiscode.javascript.path-traversal.tainted-send-file
  res.sendFile(path.resolve("keys/", params.other));
});

// Archive entries written by their own names after concatenation.
async function extractAll(directory) {
  for (const entry of directory.files) {
    const fileName = entry.path;
    const absolutePath = path.resolve("uploads/" + fileName);
    if (absolutePath.includes(path.resolve("."))) {
      // ruleid: aegiscode.javascript.path-traversal.zip-entry-written
      fs.createWriteStream("uploads/" + fileName);
    }
  }
}
async function extractChecked(directory) {
  const out = path.resolve("uploads");
  for (const entry of directory.files) {
    const target = path.resolve(out, entry.path);
    if (!target.startsWith(out + path.sep)) continue;
    // ok: aegiscode.javascript.path-traversal.zip-entry-written
    fs.createWriteStream(target);
  }
}

// File read inside a helper.
function readUpload(name) {
  return fs.readFileSync(path.join(BASE, name));
}
app.get("/uploads", (req, res) => {
  // ruleid: aegiscode.javascript.path-traversal.tainted-fs-path
  res.send(readUpload(req.query.name));
});
app.get("/uploads/basename", (req, res) => {
  // ok: aegiscode.javascript.path-traversal.tainted-fs-path
  res.send(readUpload(path.basename(req.query.name)));
});
