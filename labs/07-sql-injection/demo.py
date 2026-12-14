"""
SQL injection: auth bypass and UNION-based data theft, then the fix.

    python demo.py
"""

from __future__ import annotations

import sys

from app import SecureApp, VulnerableApp

# Attack 1: comment out the password check and log in as admin.
BYPASS_USER = "admin' --"
BYPASS_PASS = "anything"

# Attack 2: make the product search also return the users table.
UNION_PAYLOAD = "' UNION SELECT username, api_token FROM users -- "


def _login(app, label):
    who = app.login(BYPASS_USER, BYPASS_PASS)
    print(f"  {label}: login as {BYPASS_USER!r}/{BYPASS_PASS!r} -> {who}")
    return who


def _search(app, label):
    rows = app.search_products(UNION_PAYLOAD)
    leaked = [r for r in rows if str(r[1]).startswith("sk-")]
    print(f"  {label}: search returned {len(rows)} rows; leaked secrets: {leaked}")
    return leaked


def main() -> int:
    print("=== Attack 1: authentication bypass ===\n")
    vuln = VulnerableApp()
    v_login = _login(vuln, "vulnerable")
    s_login = _login(SecureApp(), "secure    ")
    print()

    print("=== Attack 2: UNION-based exfiltration via product search ===\n")
    v_leak = _search(VulnerableApp(), "vulnerable")
    s_leak = _search(SecureApp(), "secure    ")
    print()

    print("=== Sanity: the secure app still works for real input ===\n")
    good = SecureApp().login("admin", "S3cureAdminPw!")
    # A legitimate value containing a quote must still work (param != blocking quotes).
    odd = SecureApp().search_products("O'Brien")
    print(f"  valid admin login: {good}")
    print(f"  search for \"O'Brien\" ran without error: {odd == []}")
    print()

    ok = (
        v_login is not None and s_login is None       # bypass works only on vuln
        and bool(v_leak) and not s_leak               # exfil works only on vuln
        and good is not None                          # secure app still usable
    )
    print("=== Summary ===")
    print(f"  auth bypass -> vuln only:      {v_login is not None and s_login is None}")
    print(f"  data exfil  -> vuln only:      {bool(v_leak) and not s_leak}")
    print(f"  secure app still authenticates:{good is not None}")
    print(f"\nlab assertions hold: {ok}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
