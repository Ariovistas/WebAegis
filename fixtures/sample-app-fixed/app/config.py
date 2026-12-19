"""Shopfront settings, read from the environment."""

import os

DEBUG = os.environ.get("SHOP_DEBUG") == "1"
PAYMENT_API_KEY = os.environ["PAYMENT_API_KEY"]
DATABASE_URL = os.environ["DATABASE_URL"]
SESSION_SECRET = os.environ["SESSION_SECRET"]
