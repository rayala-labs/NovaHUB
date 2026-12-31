"""PBKDF2-HMAC-SHA256 hashes: pbkdf2-sha256$iterations$salt$hash (base64, 16-byte salt, 32-byte key)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os

DEFAULT_ITERATIONS = 600_000
PREFIX = "pbkdf2-sha256"
SALT_BYTES = 16
KEY_BYTES = 32


def hash_password(password: str, iterations: int = DEFAULT_ITERATIONS) -> str:
    if not password:
        raise ValueError("password")
    if iterations < 1000:
        raise ValueError("iterations")
    salt = os.urandom(SALT_BYTES)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations, KEY_BYTES)
    return "$".join([PREFIX, str(iterations), base64.b64encode(salt).decode(), base64.b64encode(key).decode()])


def _parse(stored: str | None):
    parts = (stored or "").split("$")
    if len(parts) != 4 or parts[0] != PREFIX or not parts[1].isdigit():
        return None
    it = int(parts[1])
    if it < 1000:
        return None
    try:
        salt = base64.b64decode(parts[2], validate=True)
        key = base64.b64decode(parts[3], validate=True)
    except Exception:
        return None
    if len(salt) < 8 or len(key) < 16:
        return None
    return it, salt, key


def verify(password: str | None, stored: str | None) -> bool:
    p = _parse(stored)
    if not password or p is None:
        return False
    it, salt, expected = p
    actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, it, len(expected))
    return hmac.compare_digest(actual, expected)


def verify_dummy(password: str | None, iterations: int) -> None:
    hashlib.pbkdf2_hmac("sha256", (password or "").encode(), bytes(SALT_BYTES), max(1000, iterations), KEY_BYTES)


def needs_rehash(stored: str | None, iterations: int) -> bool:
    p = _parse(stored)
    return p is None or p[0] < iterations


def validate(password: str | None, username: str | None, min_length: int) -> list[str]:
    errors: list[str] = []
    if not password:
        return ["Password is required."]
    if len(password) < min_length:
        errors.append(f"Password must be at least {min_length} characters.")
    if len(password) > 256:
        errors.append("Password must be 256 characters or fewer.")
    if username and username.strip() and username.strip().lower() in password.lower():
        errors.append("Password must not contain the user name.")
    if not password.strip():
        errors.append("Password must not be blank.")
    return errors
