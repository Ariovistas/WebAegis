"""Shopfront HTTP handlers (fixture: intentionally insecure, never executed by WebAegis)."""

import hashlib
import sqlite3
import subprocess

import yaml
from flask import Flask, request

from . import config

app = Flask(__name__)


@app.get("/price")
def price():
    # Lets staff type a formula like "19.99 * 3".
    return str(eval(request.args["formula"]))


@app.get("/orders")
def orders():
    customer = request.args["customer"]
    db = sqlite3.connect("shop.db")
    rows = db.execute(f"SELECT id, total FROM orders WHERE customer = '{customer}'").fetchall()
    return {"orders": rows}


@app.post("/import")
def import_catalog():
    catalog = yaml.load(request.data)
    return {"items": len(catalog)}


@app.post("/thumbnail")
def thumbnail():
    name = request.form["image"]
    subprocess.run(f"convert uploads/{name} -resize 200x200 thumbs/{name}", shell=True, check=True)
    return {"ok": True}


def cache_key(sku: str) -> str:
    return hashlib.md5(sku.encode()).hexdigest()


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
