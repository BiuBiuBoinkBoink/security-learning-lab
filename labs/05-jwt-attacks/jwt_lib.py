"""
A minimal JWT (JSON Web Token) implementation, from the standard library.

Just enough to show how HS256 tokens are built and verified, and where the
two classic breaks live. No PyJWT -- seeing the three dotted parts assembled
by hand is the point.

A JWT is:  base64url(header) . base64url(payload) . base64url(signature)

For HS256 the signature is HMAC-SHA256(secret, "header.payload").
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _sign_hs256(signing_input: bytes, secret: bytes) -> str:
    return b64url_encode(hmac.new(secret, signing_input, hashlib.sha256).digest())


def encode(payload: dict, secret: bytes, alg: str = "HS256") -> str:
    """Build a token. `alg="none"` produces an unsigned token (empty 3rd part)."""
    header = {"alg": alg, "typ": "JWT"}
    header_b64 = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    payload_b64 = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header_b64}.{payload_b64}".encode()

    if alg == "HS256":
        sig = _sign_hs256(signing_input, secret)
    elif alg == "none":
        sig = ""
    else:
        raise ValueError(f"unsupported alg: {alg}")
    return f"{header_b64}.{payload_b64}.{sig}"


def decode_unverified(token: str) -> tuple[dict, dict, str]:
    """Read header/payload WITHOUT checking the signature (attacker's view)."""
    header_b64, payload_b64, sig = token.split(".")
    header = json.loads(b64url_decode(header_b64))
    payload = json.loads(b64url_decode(payload_b64))
    return header, payload, sig
