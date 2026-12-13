"""
JWT forgery: alg:none and weak-secret cracking, then the hardened server.

    python demo.py
"""

from __future__ import annotations

import sys

from auth_server import InvalidToken, SecureServer, VulnerableServer
from jwt_attacker import crack_secret, forge_alg_none, forge_with_secret


def _try(server, token: str, label: str) -> bool:
    try:
        claims = server.verify(token)
        print(f"  {label}: ACCEPTED -> {claims}")
        return True
    except InvalidToken as e:
        print(f"  {label}: rejected ({e})")
        return False


def main() -> int:
    vuln = VulnerableServer()
    user_token = vuln.issue("aisyah", role="user")
    print("legitimate token issued to a normal user:")
    print(f"  {user_token}\n")

    print("=== Attack 1: alg:none (strip the signature) ===\n")
    forged = forge_alg_none(user_token, role="admin")
    print(f"forged token (note the empty 3rd segment):\n  {forged}\n")
    a1 = _try(vuln, forged, "vulnerable server")
    s1 = _try(SecureServer(), forged, "secure server   ")
    print()

    print("=== Attack 2: crack the weak HMAC secret, then forge ===\n")
    secret = crack_secret(user_token)
    print(f"recovered secret from wordlist: {secret!r}")
    admin_token = forge_with_secret(user_token, secret, role="admin")
    print(f"forged, correctly-signed admin token:\n  {admin_token}\n")
    a2 = _try(vuln, admin_token, "vulnerable server")

    # The secure server's secret is 256-bit random -> the wordlist can't touch it.
    strong = SecureServer()
    strong_token = strong.issue("aisyah", role="user")
    cracked = crack_secret(strong_token)
    print(f"  cracking the secure server's token with the same wordlist: {cracked}")
    print()

    print("=== Summary ===")
    ok = a1 and not s1 and a2 and cracked is None
    print(f"  attack 1 beats vulnerable server:      {a1}")
    print(f"  attack 1 blocked by secure server:     {not s1}")
    print(f"  attack 2 beats vulnerable (weak secret):{a2}")
    print(f"  secure server's strong secret holds:   {cracked is None}")
    print(f"\nlab assertions hold: {ok}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
