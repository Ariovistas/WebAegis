// ledger-api: fictional demo service. Intentionally insecure for the WebAegis demo.
const express = require("express");
const cors = require("cors");
const { exec } = require("child_process");
const fs = require("fs");
const path = require("path");
const db = require("./db");

const app = express();
app.use(cors({ origin: "*", credentials: true }));

app.get("/entries", async (req, res) => {
  const rows = await db.query(`SELECT * FROM entries WHERE account = '${req.query.account}'`);
  res.json(rows);
});

app.get("/statements/:name", (req, res) => {
  res.sendFile(path.join(__dirname, "statements", req.params.name));
});

app.post("/exports", (req, res) => {
  exec(`tar czf /tmp/export.tgz ${req.body.folder}`, () => res.sendStatus(202));
});

app.get("/continue", (req, res) => res.redirect(req.query.next));

app.post("/session", (req, res) => {
  const sessionToken = Math.random().toString(36).slice(2);
  res.cookie("ledger_session", sessionToken, { httpOnly: false });
  res.json({ ok: true });
});

module.exports = app;
