# Labeled positives for the Python rules. Never executed.
import hashlib
import os
import pickle
import random
import subprocess
import tempfile
import xml.etree.ElementTree as ET

import jwt
import requests
import yaml
from flask import Flask, redirect, render_template_string, request, send_file
from flask_cors import CORS

app = Flask(__name__)
app.config["SECRET_KEY"] = "inert-corpus-value"  # expect: PY-HARDCODED-SECRET-KEY
CORS(app, origins="*", supports_credentials=True)  # expect: PY-CORS-WILDCARD-CREDENTIALS


def handlers(cur, data, token):
    eval(data)  # expect: PY-EVAL
    os.system("ls " + data)  # expect: PY-SHELL-INJECTION
    subprocess.run(data, shell=True)  # expect: PY-SHELL-INJECTION
    pickle.loads(data)  # expect: PY-UNSAFE-DESERIALIZE
    yaml.load(data)  # expect: PY-UNSAFE-DESERIALIZE
    cur.execute("SELECT * FROM t WHERE id = %s" % data)  # expect: PY-SQL-STRING
    cur.execute(f"DELETE FROM t WHERE id = {data}")  # expect: PY-SQL-STRING
    render_template_string("<p>" + data + "</p>")  # expect: PY-SSTI
    jwt.decode(token, options={"verify_signature": False})  # expect: PY-JWT-NO-VERIFY
    requests.get("https://example.invalid", verify=False, timeout=5)  # expect: PY-TLS-VERIFY-OFF
    hashlib.md5(data)  # expect: PY-WEAK-HASH
    ET.fromstring(data)  # expect: PY-XML-UNSAFE
    session_token = random.random()  # expect: PY-INSECURE-RANDOM
    tempfile.mktemp()  # expect: PY-TEMPFILE-MKTEMP
    requests.post("https://example.invalid/hook", json={})  # expect: PY-REQUESTS-NO-TIMEOUT
    return session_token


@app.route("/go")
def go():
    return redirect(request.args["next"])  # expect: PY-OPEN-REDIRECT


@app.route("/file")
def file():
    return send_file(request.args["name"])  # expect: PY-PATH-FROM-REQUEST


if __name__ == "__main__":
    app.run(debug=True)  # expect: PY-DEBUG-MODE
    app.run(host="0.0.0.0", port=8000)  # expect: PY-BIND-ALL-INTERFACES
