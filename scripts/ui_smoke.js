// UI smoke test: signs in to a running server and clicks through every page in jsdom.
// Setup:  npm install --no-save jsdom@24
//         webaegis --workspace demo/.webaegis demo
//         webaegis --workspace demo/.webaegis serve
// Run:    node scripts/ui_smoke.js http://127.0.0.1:8765
// Uses the demo's fake accounts (rex is the reviewer, ada the admin). Exits 1 on any failure.
const { JSDOM } = require("jsdom");
const base = process.argv[2] || "http://127.0.0.1:8765";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failures = 0;
const check = (ok, what) => { console.log((ok ? "ok   " : "FAIL ") + what); if (!ok) failures++; };

async function browser() {
  const html = await (await fetch(base + "/")).text();
  const js = await (await fetch(base + "/static/app.js")).text();
  const dom = new JSDOM(html.replace(/<script[^>]*><\/script>/, ""), { url: base + "/", runScripts: "outside-only", pretendToBeVisual: true });
  const w = dom.window;
  const errors = [];
  w.addEventListener("error", (e) => errors.push(e.message));
  let cookie = "";
  w.fetch = async (p, o = {}) => {
    const res = await fetch(new URL(p, base), { ...o, headers: { ...(o.headers || {}), cookie }, redirect: "manual" });
    const set = res.headers.get("set-cookie");
    if (set) cookie = set.split(";")[0];
    return res;
  };
  w.eval(js);
  await sleep(400);
  return { w, d: w.document, errors };
}

async function signIn(b, user, pass) {
  b.d.getElementById("login-user").value = user;
  b.d.getElementById("login-pass").value = pass;
  b.d.getElementById("login-form").dispatchEvent(new b.w.Event("submit", { cancelable: true }));
  await sleep(700);
}
async function go(b, hash) { b.w.location.hash = hash; await sleep(700); }
const text = (b) => b.d.getElementById("view").textContent;

(async () => {
  const b = await browser();
  check(!b.d.getElementById("login").hidden, "login form shown when signed out");
  await signIn(b, "rex", "wrong-password-123");
  check(b.d.getElementById("login-error").textContent.length > 0, "wrong password is refused");
  await signIn(b, "rex", "demo-reviewer-password");
  check(b.d.getElementById("who-name").textContent === "rex", "signed in as rex (reviewer)");
  check(/Projects/.test(text(b)) && /shopfront/.test(text(b)), "overview lists projects");
  check(b.d.querySelector('#nav a[data-route="admin"]').hidden, "admin link hidden for reviewer");

  await go(b, "#/runs");
  const runLinks = [...b.d.querySelectorAll('#view a[href^="#/run/"]')];
  check(runLinks.length >= 5, `runs page lists ${runLinks.length} run links`);
  await go(b, runLinks[runLinks.length - 1].getAttribute("href"));
  check(/Policy gate/.test(text(b)) && /Coverage/.test(text(b)), "run page shows gate and coverage");
  const rows = b.d.querySelectorAll("#view tr.click");
  check(rows.length > 0, `run page lists ${rows.length} findings`);

  rows[0].click();
  await sleep(600);
  check(!b.d.getElementById("drawer").hidden, "finding drawer opens");
  check(/History/.test(b.d.getElementById("drawer").textContent), "drawer shows history");
  const evalBtn = [...b.d.querySelectorAll("#view button")].find((x) => /Evaluate/.test(x.textContent));
  evalBtn.click();
  await sleep(600);
  check(/PASS|FAIL|INCOMPLETE/.test(text(b)), "gate re-evaluated from the UI");

  for (const [hash, want] of [["#/compare", /Compare runs/], ["#/exceptions", /Exceptions/], ["#/policy", /Current revision/],
    ["#/exports", /Exports/], ["#/audit", /chain intact/]]) {
    await go(b, hash);
    check(want.test(text(b)), `${hash} renders`);
  }
  await go(b, "#/compare");
  b.d.querySelector("#view form").dispatchEvent(new b.w.Event("submit", { cancelable: true }));
  await sleep(900);
  check(/Comparison/.test(text(b)) && /Resolved/.test(text(b)), "comparison created from the UI");

  const a = await browser();
  await signIn(a, "ada", "demo-admin-password");
  await go(a, "#/admin");
  check(/Users/.test(text(a)) && /Approved scopes/.test(text(a)), "admin page shows users and scopes");
  check(!/demo-admin-password/.test(a.d.body.innerHTML), "no password left in the page");

  b.d.getElementById("logout").click();
  await sleep(500);
  check(!b.d.getElementById("login").hidden, "sign out returns to login");
  const errs = [...b.errors, ...a.errors];
  check(errs.length === 0, "no script errors" + (errs.length ? ": " + errs.join("; ") : ""));
  console.log(failures ? `${failures} check(s) failed` : "UI smoke test passed");
  process.exit(failures ? 1 : 0);
})();
