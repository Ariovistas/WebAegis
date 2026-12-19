"""Calls the payment provider (fixture)."""

import requests

from . import config


def charge(order_id: str, cents: int) -> dict:
    resp = requests.post(
        "https://payments.example/charge",
        json={"order": order_id, "amount": cents},
        headers={"Authorization": f"Bearer {config.PAYMENT_API_KEY}"},
        verify=False,
        timeout=10,
    )
    return resp.json()
