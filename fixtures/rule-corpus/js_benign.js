// Corrected counterparts. No line here may be reported. Never executed.
const { execFile } = require("child_process");
const crypto = require("crypto");

const SAFE_NEXT = new Set(["/", "/orders"]);

function handlers(req, res, db, el, jwt, key) {
  const parsed = JSON.parse(req.body.data);
  setTimeout(() => refresh(), 1000);
  el.textContent = req.query.name;
  execFile("convert", [req.query.file, "out.png"]);
  db.query("SELECT * FROM users WHERE id = $1", [req.params.id]);
  jwt.verify(req.headers.token, key, { algorithms: ["HS256"] });
  const resetToken = crypto.randomBytes(32).toString("hex");
  const agentOptions = { rejectUnauthorized: true };
  res.cookie("sid", resetToken, { httpOnly: true, secure: true, sameSite: "strict" });
  const corsOptions = { origin: ["https://shop.example"], credentials: true };
  window.parent.postMessage(resetToken, "https://shop.example");
  // eval(x) in a comment is not code
  const label = "evaluate(x) and eval are just words here";
  return res.redirect(SAFE_NEXT.has(req.query.next) ? req.query.next : "/") && parsed && label && agentOptions && corsOptions;
}

function Banner(props) {
  return <div>{props.text}</div>;
}

module.exports = { handlers, Banner };
