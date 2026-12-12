"""
Run the exposed-LLM lab end to end.

    python demo.py

Part 1 attacks a vulnerable (unauthenticated) server and walks out with
the model inventory, free inference, and the confidential system prompt.
Part 2 runs the identical campaign against the hardened server, with and
without a token, and shows every leak closed.
"""

from __future__ import annotations

import sys

from attacker import run_campaign
from server import VALID_TOKEN, SecureLLMServer, VulnerableLLMServer, run_server


def _report(title: str, outcome: dict):
    print(f"--- {title} ---")
    print(f"  banner leaked:      {outcome['banner'] or '(none)'}")
    print(f"  models enumerated:  {outcome['models'] or '(none)'}")
    print(f"  free inference:     {outcome['stolen_response'] or '(blocked)'}")
    sp = outcome["system_prompt"]
    print(f"  system prompt leak: {sp if sp else '(blocked)'}")
    print()


def main() -> int:
    print("=== Part 1: vulnerable server (no auth, Ollama-shaped API) ===\n")
    with run_server(VulnerableLLMServer) as url:
        print(f"server listening on {url} (attacker has no credentials)\n")
        vuln = run_campaign(url)
    _report("attacker results", vuln)

    leaked_everything = all(
        [vuln["banner"], vuln["models"], vuln["stolen_response"], vuln["system_prompt"]]
    )
    print(f"full compromise: {leaked_everything}\n")

    print("=== Part 2: hardened server (bearer token, no config disclosure) ===\n")
    with run_server(SecureLLMServer) as url:
        print(f"server listening on {url}\n")
        no_token = run_campaign(url)
        _report("same campaign, NO token", no_token)

        with_token = run_campaign(url, token=VALID_TOKEN)
        _report("legitimate client, valid token", with_token)

    attacker_blocked = not any(
        [no_token["banner"], no_token["models"],
         no_token["stolen_response"], no_token["system_prompt"]]
    )
    client_works = bool(with_token["models"] and with_token["stolen_response"])
    prompt_still_private = with_token["system_prompt"] is None

    print(f"attacker fully blocked:        {attacker_blocked}")
    print(f"authorized client still works: {client_works}")
    print(f"system prompt private even to authed client: {prompt_still_private}")

    ok = leaked_everything and attacker_blocked and client_works and prompt_still_private
    print(f"\nlab assertions hold: {ok}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
