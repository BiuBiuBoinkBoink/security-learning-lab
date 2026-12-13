import pytest

from attacker import run_campaign
from server import (
    CONFIDENTIAL_SYSTEM_PROMPT,
    VALID_TOKEN,
    SecureLLMServer,
    VulnerableLLMServer,
    run_server,
)


@pytest.fixture
def vuln_url():
    with run_server(VulnerableLLMServer) as url:
        yield url


@pytest.fixture
def secure_url():
    with run_server(SecureLLMServer) as url:
        yield url


def test_vulnerable_server_leaks_everything(vuln_url):
    r = run_campaign(vuln_url)
    assert r["banner"] and "ollama" in r["banner"].lower()
    assert "privasi-legal-ast:7b" in r["models"]
    assert r["stolen_response"] is not None
    assert r["system_prompt"] == CONFIDENTIAL_SYSTEM_PROMPT


def test_secure_server_blocks_unauthenticated(secure_url):
    r = run_campaign(secure_url)  # no token
    assert r["banner"] is None
    assert r["models"] == []
    assert r["stolen_response"] is None
    assert r["system_prompt"] is None


def test_secure_server_serves_authorized_client(secure_url):
    r = run_campaign(secure_url, token=VALID_TOKEN)
    assert "privasi-legal-ast:7b" in r["models"]
    assert r["stolen_response"] is not None


def test_system_prompt_never_disclosed_even_with_token(secure_url):
    # Fixing auth is not enough: the config-leaking endpoint stays closed.
    r = run_campaign(secure_url, token=VALID_TOKEN)
    assert r["system_prompt"] is None


def test_wrong_token_is_rejected(secure_url):
    r = run_campaign(secure_url, token="sk-not-the-real-token")
    assert r["models"] == []
