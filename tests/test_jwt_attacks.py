import pytest

import jwt_lib
from auth_server import WEAK_SECRET, InvalidToken, SecureServer, VulnerableServer
from jwt_attacker import crack_secret, forge_alg_none, forge_with_secret


def test_roundtrip_valid_token():
    s = VulnerableServer()
    tok = s.issue("aisyah", role="user")
    assert s.verify(tok) == {"sub": "aisyah", "role": "user"}


def test_alg_none_beats_vulnerable_server():
    s = VulnerableServer()
    tok = s.issue("aisyah", role="user")
    forged = forge_alg_none(tok, role="admin")
    assert forged.endswith(".")              # empty signature segment
    assert s.verify(forged)["role"] == "admin"


def test_alg_none_blocked_by_secure_server():
    s = SecureServer()
    forged = forge_alg_none(s.issue("aisyah"), role="admin")
    with pytest.raises(InvalidToken):
        s.verify(forged)


def test_weak_secret_is_cracked_and_forged():
    s = VulnerableServer()
    tok = s.issue("aisyah", role="user")
    assert crack_secret(tok) == WEAK_SECRET
    admin = forge_with_secret(tok, WEAK_SECRET, role="admin")
    assert s.verify(admin)["role"] == "admin"   # perfectly signed, accepted


def test_strong_secret_resists_wordlist():
    s = SecureServer()
    assert crack_secret(s.issue("aisyah")) is None


def test_tampered_payload_fails_signature_check():
    s = SecureServer()
    tok = s.issue("aisyah", role="user")
    h, p, sig = tok.split(".")
    evil = jwt_lib.b64url_encode(b'{"sub":"aisyah","role":"admin"}')
    with pytest.raises(InvalidToken):
        s.verify(f"{h}.{evil}.{sig}")


def test_secure_server_rejects_expired_token():
    s = SecureServer(secret=b"x" * 32, ttl_seconds=100)
    tok = s.issue("aisyah", now=1000)
    assert s.verify(tok, now=1050)["sub"] == "aisyah"   # still valid
    with pytest.raises(InvalidToken):
        s.verify(tok, now=2000)                          # past exp
