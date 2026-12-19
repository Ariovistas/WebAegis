"""Calls the payment provider (fixture, after fixes)."""

import requests

from . import config


def charge(order_id: str, cents: int) -> dict:
    resp = requests.post(
        "https://payments.example/charge",
        json={"order": order_id, "amount": cents},
        headers={"Authorization": f"Bearer {config.PAYMENT_API_KEY}"},
        timeout=10,
    )
    return resp.json()
