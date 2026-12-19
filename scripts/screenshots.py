"""Capture the README screenshots from a running WebAegis server.

Uses Chromium through PyQt6-WebEngine, so no browser download is needed:

    pip install PyQt6 PyQt6-WebEngine
    webaegis --workspace demo/.webaegis demo
    webaegis --workspace demo/.webaegis serve &
    QTWEBENGINE_CHROMIUM_FLAGS="--no-sandbox --disable-gpu" xvfb-run -a \\
        python scripts/screenshots.py http://127.0.0.1:8765 docs/screenshots

Signs in with the demo's fake accounts (rex the reviewer, ada the admin).
"""

import json
import sys
import urllib.request
from pathlib import Path

from PyQt6.QtCore import QTimer, QUrl
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtWidgets import QApplication

BASE, OUT = sys.argv[1].rstrip("/"), Path(sys.argv[2])
OUT.mkdir(parents=True, exist_ok=True)


def api_get(path: str, user: str, password: str):
    login = urllib.request.Request(BASE + "/api/v1/auth/login", method="POST",
                                   data=json.dumps({"username": user, "password": password}).encode(),
                                   headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(login) as res:
        cookie = res.headers["set-cookie"].split(";")[0]
    with urllib.request.urlopen(urllib.request.Request(BASE + path, headers={"Cookie": cookie})) as res:
        return json.loads(res.read())


runs = api_get("/api/v1/runs?limit=200", "rex", "demo-reviewer-password")["items"]
shop_base = next(r for r in reversed(runs) if r["snapshot_label"] == "sample-app" and r["profile"] == "default")
ledger = next(r for r in runs if r["snapshot_label"] == "ledger-api")

SIGN_IN = """(function(u,p){document.getElementById('login-user').value=u;document.getElementById('login-pass').value=p;
document.getElementById('login-form').dispatchEvent(new Event('submit',{cancelable:true}));})('%s','%s')"""
OPEN_FIRST = "document.querySelector('#view tr.click').click()"
CLOSE = "document.getElementById('drawer').hidden=true"
COMPARE = "document.querySelector('#view form').dispatchEvent(new Event('submit',{cancelable:true}))"
LOGOUT = "document.getElementById('logout').click()"

STEPS = [
    ("js", "", 1200, "login"),
    ("js", SIGN_IN % ("rex", "demo-reviewer-password"), 1500, "overview"),
    ("hash", f"#/run/{shop_base['id']}", 1500, "run"),
    ("js", OPEN_FIRST, 1000, "finding"),
    ("js", CLOSE, 300, None),
    ("hash", f"#/run/{ledger['id']}", 1500, "run-ledger"),
    ("hash", "#/compare", 800, None),
    ("js", COMPARE, 1500, "comparison"),
    ("hash", "#/exceptions", 900, "exceptions"),
    ("hash", "#/policy", 900, "policy"),
    ("hash", "#/audit", 900, "audit"),
    ("js", LOGOUT, 800, None),
    ("js", SIGN_IN % ("ada", "demo-admin-password"), 1300, None),
    ("hash", "#/admin", 1000, "admin"),
]

app = QApplication(sys.argv)
view = QWebEngineView()
view.resize(1440, 900)
view.show()


def run_step(i: int = 0) -> None:
    if i == len(STEPS):
        app.quit()
        return
    kind, arg, wait, name = STEPS[i]
    if kind == "hash":
        view.page().runJavaScript(f"location.hash = {json.dumps(arg)}")
    elif arg:
        view.page().runJavaScript(arg)

    def capture() -> None:
        if name:
            view.grab().save(str(OUT / f"{name}.png"))
            print("saved", name)
        run_step(i + 1)

    QTimer.singleShot(wait, capture)


view.loadFinished.connect(lambda ok: QTimer.singleShot(300, run_step) if ok else app.quit())
view.load(QUrl(BASE + "/"))
app.exec()
