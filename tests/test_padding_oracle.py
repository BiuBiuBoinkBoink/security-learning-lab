import pytest

from padding_oracle import (
    BLOCK,
    SECRET,
    AttackFailed,
    FixedServer,
    VulnerableServer,
    padding_oracle_attack,
)


@pytest.mark.parametrize(
    "plaintext",
    [
        SECRET,
        b"A",                    # single short block
        b"B" * BLOCK,            # exact block -> full padding block appended
        b"ends in two\x02\x02",  # tricky case for the last-byte false positive
        bytes(range(40)),        # binary data
    ],
)
def test_attack_recovers_plaintext(plaintext):
    server = VulnerableServer()
    token = server.issue_token(plaintext)
    assert padding_oracle_attack(server.check_token, token) == plaintext


def test_attack_uses_few_queries():
    server = VulnerableServer()
    token = server.issue_token(SECRET)
    padding_oracle_attack(server.check_token, token)
    # Worst case is 256 per byte; a working attack averages ~128-150.
    assert server.queries < 200 * (len(token) - BLOCK)


def test_attack_fails_against_gcm():
    server = FixedServer()
    token = server.issue_token(SECRET)
    usable = token[: (len(token) // BLOCK) * BLOCK]
    with pytest.raises(AttackFailed):
        padding_oracle_attack(server.check_token, usable)


def test_fixed_server_accepts_its_own_tokens():
    server = FixedServer()
    assert server.check_token(server.issue_token(SECRET)) is True
