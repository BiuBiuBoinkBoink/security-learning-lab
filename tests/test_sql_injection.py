from app import SecureApp, VulnerableApp

UNION = "' UNION SELECT username, api_token FROM users -- "


def test_vulnerable_auth_bypass():
    app = VulnerableApp()
    who = app.login("admin' --", "wrong-password")
    assert who == {"username": "admin", "role": "admin"}


def test_vulnerable_or_true_bypass():
    app = VulnerableApp()
    assert app.login("x' OR '1'='1", "x' OR '1'='1") is not None


def test_vulnerable_union_exfiltrates_tokens():
    rows = VulnerableApp().search_products(UNION)
    leaked = [r for r in rows if str(r[1]).startswith("sk-")]
    assert ("admin", "sk-live-admin-4471") in leaked


def test_secure_login_rejects_injection():
    assert SecureApp().login("admin' --", "wrong-password") is None


def test_secure_search_treats_injection_as_literal():
    rows = SecureApp().search_products(UNION)
    # The payload is matched as a literal product name -> nothing, no user data.
    assert rows == []


def test_secure_app_still_authenticates_valid_user():
    assert SecureApp().login("admin", "S3cureAdminPw!") == {"username": "admin", "role": "admin"}


def test_parameterized_query_handles_legitimate_quote():
    # Param queries are not "block quotes" -- O'Brien must work fine.
    assert SecureApp().search_products("O'Brien") == []
