"""
Two auth servers that issue and verify JWT session tokens.

`VulnerableServer` makes the two mistakes that show up in real audits again
and again:
  * it trusts the token's own `alg` header -- including `alg: none`
  * it's deployed with a weak, guessable HMAC secret

`SecureServer` pins the algorithm, uses a strong random secret, compares the
signature in constant time, and enforces expiry.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass

import jwt_lib


class InvalidToken(Exception):
    pass


# A weak secret, straight off a password list. The whole point of attack #2.
WEAK_SECRET = b"s3cr3t"


@dataclass
class VulnerableServer:
    secret: bytes = WEAK_SECRET

    def issue(self, user: str, role: str = "user") -> str:
        return jwt_lib.encode({"sub": user, "role": role}, self.secret)

    def verify(self, token: str) -> dict:
        """Honors the alg in the header. This is the bug."""
        header, payload, sig = jwt_lib.decode_unverified(token)
        alg = header.get("alg")

        if alg == "none":
            # "The token says it needs no signature, so... ok!"
            return payload

        if alg == "HS256":
            header_b64, payload_b64, _ = token.split(".")
            expected = jwt_lib._sign_hs256(f"{header_b64}.{payload_b64}".encode(), self.secret)
            if sig == expected:  # non-constant-time, but the real sin is above
                return payload
            raise InvalidToken("bad signature")

        raise InvalidToken(f"unsupported alg: {alg}")


@dataclass
class SecureServer:
    # Strong, random, 256-bit secret -- not guessable from a wordlist.
    secret: bytes = None
    ttl_seconds: int = 3600

    def __post_init__(self):
        if self.secret is None:
            self.secret = secrets.token_bytes(32)

    def issue(self, user: str, role: str = "user", now: int | None = None) -> str:
        now = int(time.time()) if now is None else now
        return jwt_lib.encode(
            {"sub": user, "role": role, "iat": now, "exp": now + self.ttl_seconds},
            self.secret,
        )

    def verify(self, token: str, now: int | None = None) -> dict:
        header, payload, sig = jwt_lib.decode_unverified(token)

        # 1. Pin the algorithm. Never trust the header's choice.
        if header.get("alg") != "HS256":
            raise InvalidToken(f"alg not allowed: {header.get('alg')}")

        # 2. Verify the signature in constant time.
        header_b64, payload_b64, _ = token.split(".")
        expected = jwt_lib._sign_hs256(f"{header_b64}.{payload_b64}".encode(), self.secret)
        if not hmac.compare_digest(sig, expected):
            raise InvalidToken("bad signature")

        # 3. Enforce expiry.
        now = int(time.time()) if now is None else now
        if "exp" in payload and now >= payload["exp"]:
            raise InvalidToken("token expired")

        return payload


# Used only to make the demo's constant-time note concrete.
def _digest_name(secret: bytes) -> str:
    return hashlib.sha256(secret).hexdigest()[:8]
