"""Shopfront HTTP handlers (fixture, after fixes)."""

import ast
import hashlib
import operator
import sqlite3
import subprocess

import yaml
from flask import Flask, abort, request

from . import config

app = Flask(__name__)
_OPS = {ast.Mult: operator.mul, ast.Add: operator.add, ast.Sub: operator.sub, ast.Div: operator.truediv}


def _calc(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
        return _OPS[type(node.op)](_calc(node.left), _calc(node.right))
    raise ValueError("unsupported formula")


@app.get("/price")
def price():
    return str(_calc(ast.parse(request.args["formula"], mode="eval").body))


@app.get("/orders")
def orders():
    customer = request.args["customer"]
    db = sqlite3.connect("shop.db")
    rows = db.execute("SELECT id, total FROM orders WHERE customer = ?", (customer,)).fetchall()
    return {"orders": rows}


@app.post("/import")
def import_catalog():
    catalog = yaml.safe_load(request.data)
    return {"items": len(catalog)}


@app.post("/thumbnail")
def thumbnail():
    name = request.form["image"]
    if not name.replace("-", "").replace("_", "").replace(".", "").isalnum():
        abort(400)
    subprocess.run(["convert", f"uploads/{name}", "-resize", "200x200", f"thumbs/{name}"], check=True)
    return {"ok": True}


def cache_key(sku: str) -> str:
    return hashlib.md5(sku.encode()).hexdigest()


if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=config.DEBUG)
