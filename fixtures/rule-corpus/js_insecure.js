// Labeled positives for the JavaScript rules. Never executed.
const { exec } = require("child_process");
const fs = require("fs");

function handlers(req, res, db, el, jwt, key) {
  eval(req.body.code); // expect: JS-EVAL
  setTimeout("refresh()", 1000); // expect: JS-STRING-TIMER
  el.innerHTML = req.query.name; // expect: JS-INNERHTML
  exec(`convert ${req.query.file} out.png`); // expect: JS-CHILD-PROCESS-EXEC
  db.query(`SELECT * FROM users WHERE id = ${req.params.id}`); // expect: JS-SQL-TEMPLATE
  jwt.verify(req.headers.token, key, { algorithms: ["none", "HS256"] }); // expect: JS-JWT-NONE-ALG
  const resetToken = Math.random().toString(36); // expect: JS-INSECURE-RANDOM
  const agentOptions = { rejectUnauthorized: false }; // expect: JS-TLS-REJECT-UNAUTHORIZED
  res.cookie("sid", resetToken, { httpOnly: false }); // expect: JS-COOKIE-NO-HTTPONLY
  const corsOptions = { origin: "*", credentials: true }; // expect: JS-CORS-WILDCARD-CREDENTIALS
  fs.readFileSync(req.query.path); // expect: JS-PATH-FROM-REQUEST
  window.parent.postMessage(resetToken, "*"); // expect: JS-POSTMESSAGE-WILDCARD
  return res.redirect(req.query.next); // expect: JS-OPEN-REDIRECT
}

function Banner(props) {
  return <div dangerouslySetInnerHTML={{ __html: props.html }} />; // expect: JS-DANGEROUSLY-SET-HTML
}

module.exports = { handlers, Banner, agentOptions: null, corsOptions: null };
