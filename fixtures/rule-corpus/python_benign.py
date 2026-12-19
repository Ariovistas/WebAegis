# Corrected counterparts. No line here may be reported. Never executed.
import ast
import hashlib
import os
import secrets
import subprocess
import tempfile

import defusedxml.ElementTree as ET
import jwt
import requests
import yaml
from flask import Flask, redirect, render_template, request, send_from_directory, url_for
from flask_cors import CORS

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["APP_SECRET_KEY"]
CORS(app, origins=["https://shop.example"], supports_credentials=True)
SAFE = {"home": "/", "orders": "/orders"}


def handlers(cur, data, token, key):
    ast.literal_eval(data)
    subprocess.run(["ls", data], check=True)
    yaml.safe_load(data)
    yaml.load(data, Loader=yaml.SafeLoader)
    cur.execute("SELECT * FROM t WHERE id = ?", (data,))
    render_template("page.html", value=data)
    jwt.decode(token, key, algorithms=["HS256"])
    requests.get("https://example.invalid", timeout=5)
    hashlib.sha256(data)
    hashlib.md5(data, usedforsecurity=False)
    ET.fromstring(data)
    session_token = secrets.token_urlsafe(32)
    tempfile.mkstemp()
    evaluation = "eval(x) is only text in this string"
    return session_token, evaluation


@app.route("/go")
def go():
    return redirect(url_for(SAFE.get(request.args.get("next"), "home")))


@app.route("/file")
def file():
    return send_from_directory("reports", "summary.pdf")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000)
