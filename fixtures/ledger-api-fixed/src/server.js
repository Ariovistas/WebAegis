// ledger-api (fixed): fictional demo service.
const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const db = require("./db");
const { startExport } = require("./exports");

const app = express();
app.use(cors({ origin: ["https://ledger.example"], credentials: true }));

app.get("/entries", async (req, res) => {
  const rows = await db.query("SELECT * FROM entries WHERE account = $1", [req.query.account]);
  res.json(rows);
});

app.get("/statements/:name", async (req, res) => {
  const doc = await db.statementFor(req.user, req.params.name);
  res.type("application/pdf").send(doc);
});

app.post("/exports", (req, res) => {
  startExport(req.user, req.body.folderId);
  res.sendStatus(202);
});

const SAFE_NEXT = new Set(["/", "/entries"]);
app.get("/continue", (req, res) => res.redirect(SAFE_NEXT.has(req.query.next) ? req.query.next : "/"));

app.post("/session", (req, res) => {
  const value = crypto.randomBytes(32).toString("hex");
  res.cookie("ledger_session", value, { httpOnly: true, secure: true, sameSite: "strict" });
  res.json({ ok: true });
});

module.exports = app;
