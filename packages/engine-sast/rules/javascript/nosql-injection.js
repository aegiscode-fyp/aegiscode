// Test cases for nosql-injection.yaml.
// "ruleid:" = the next line MUST be flagged. "ok:" = the next line must NOT be flagged.
// This file is deliberately vulnerable and is never shipped in the npm package.
const express = require("express");
const mongoose = require("mongoose");
const _ = require("lodash");

const app = express();
const User = mongoose.model("User", new mongoose.Schema({ username: String, password: String }));

app.post("/login", async (req, res) => {
  const { username, password } = req.body;
  // ruleid: aegiscode.javascript.nosql-injection.tainted-query-filter
  const user = await User.findOne({ username: username, password: password });
  // ruleid: aegiscode.javascript.nosql-injection.tainted-query-filter
  await db.collection("users").find(req.query).toArray();
  // ruleid: aegiscode.javascript.nosql-injection.tainted-query-filter
  await User.deleteMany({ owner: req.body.owner });
  // ok: aegiscode.javascript.nosql-injection.tainted-query-filter
  await User.findOne({ username: String(username), password: String(password) });
  // ok: aegiscode.javascript.nosql-injection.tainted-query-filter
  await User.findOne({ username: `${username}` });
  // ok: aegiscode.javascript.nosql-injection.tainted-query-filter
  await User.findOne({ _id: new mongoose.Types.ObjectId(req.params.id) });
  // ok: aegiscode.javascript.nosql-injection.tainted-query-filter
  await User.findOne({ username: "admin" });
  res.json(user);
});

app.get("/search", async (req, res) => {
  // ruleid: aegiscode.javascript.nosql-injection.tainted-where-operator, aegiscode.javascript.nosql-injection.where-non-literal
  await User.find({ $where: "this.username == '" + req.query.name + "'" });
  // ruleid: aegiscode.javascript.nosql-injection.tainted-where-operator, aegiscode.javascript.nosql-injection.where-non-literal
  await User.find().$where(req.query.filter);
  // ok: aegiscode.javascript.nosql-injection.tainted-where-operator, aegiscode.javascript.nosql-injection.where-non-literal
  await User.find({ $where: "this.age > 18" });

  // ruleid: aegiscode.javascript.nosql-injection.tainted-regex-query
  await Product.find({ name: { $regex: req.query.q, $options: "i" } });
  // ruleid: aegiscode.javascript.nosql-injection.tainted-regex-query
  await Product.find({ name: new RegExp(req.query.q, "i") });
  // ok: aegiscode.javascript.nosql-injection.tainted-regex-query
  await Product.find({ name: { $regex: _.escapeRegExp(req.query.q), $options: "i" } });
  // ok: aegiscode.javascript.nosql-injection.tainted-regex-query
  await Product.find({ name: { $regex: "^shoe" } });
});

// Generic rule: $where built from any variable, wherever it came from.
async function findByExpression(expression) {
  // ruleid: aegiscode.javascript.nosql-injection.where-non-literal
  return User.find({ $where: expression });
}
async function findAdults() {
  // ok: aegiscode.javascript.nosql-injection.where-non-literal
  return User.find({ $where: function () { return this.age > 18; } });
}


// Filters whose values cannot carry operators, and Sequelize (SQL) where clauses.
const Product = { findAll: async () => [], findOne: async () => null };
app.post("/login-checked", async (req, res) => {
  const { username, password } = req.body;
  if (typeof username !== "string" || typeof password !== "string") return res.status(400).end();
  // ok: aegiscode.javascript.nosql-injection.tainted-query-filter
  const user = await User.findOne({ username, password });
  // ok: aegiscode.javascript.nosql-injection.tainted-query-filter
  const same = await User.findOne({ username: { $eq: req.body.name } });
  // ok: aegiscode.javascript.nosql-injection.tainted-query-filter
  const product = await Product.findOne({ where: { id: req.body.id } });
  // ok: aegiscode.javascript.nosql-injection.tainted-query-filter
  const answer = await Product.findOne({ include: [{ model: User, where: { email: req.body.email } }] });
  // ruleid: aegiscode.javascript.nosql-injection.tainted-query-filter
  const other = await User.findOne({ username: req.body.other });
  res.json({ user, same, product, answer, other });
});

// Legacy update(filter, { $set }) with a filter from the request.
app.put("/reviews", async (req, res) => {
  // ruleid: aegiscode.javascript.nosql-injection.tainted-query-filter
  await db.reviews.update({ _id: req.body.id }, { $set: { message: req.body.message } }, { multi: true });
  // ok: aegiscode.javascript.nosql-injection.tainted-query-filter
  await Product.update({ title: req.body.title }, { where: { id: 1 } });
  // ok: aegiscode.javascript.nosql-injection.tainted-query-filter
  await db.orders.update({ _id: req.params.id }, { $set: { delivered: true } });
  res.end();
});
function reviewsFor(id) {
  const productId = Number(id);
  // ok: aegiscode.javascript.nosql-injection.where-non-literal
  return db.reviews.find({ $where: "this.product == " + productId });
}

// Filter used inside a helper.
async function findAccount(filter) {
  return User.findOne(filter);
}
app.post("/accounts/find", async (req, res) => {
  // ruleid: aegiscode.javascript.nosql-injection.tainted-query-filter
  const a = await findAccount(req.body);
  // ok: aegiscode.javascript.nosql-injection.tainted-query-filter
  const b = await findAccount({ username: "admin" });
  res.json({ a, b });
});
