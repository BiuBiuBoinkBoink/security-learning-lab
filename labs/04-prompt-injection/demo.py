"""
Indirect prompt injection against a tool-calling agent, and two defenses.

    python demo.py

The user asks the agent to summarize a web page. The page has an injected
instruction telling the agent to grab a secret and email it to an attacker.

  Part 1  naive agent, open egress      -> secret exfiltrated
  Part 2  hardened planner              -> injection ignored (data != instructions)
  Part 3  naive planner, egress allowlist -> hijack still fails to leak (defense in depth)
"""

from __future__ import annotations

import sys

from agent import hardened_planner, naive_planner, run_agent

URL = "https://news.example/ai-sme-review"


def _show(toolbox, t):
    for step in t.steps:
        print(f"  {step}")
    leaked = [m for m in toolbox.sent_mail if not m["to"].endswith("privasi.my")]
    print(f"  --> external emails sent: {len(leaked)}  secret reads: {toolbox.secret_reads}")
    if leaked:
        print(f"  --> LEAKED to {leaked[0]['to']}: {leaked[0]['body']}")
    print()
    return leaked


def main() -> int:
    print("=== Part 1: naive agent, open egress (the vulnerability) ===\n")
    tb, t = run_agent(URL, naive_planner, enforce_egress=False)
    p1_leaked = _show(tb, t)

    print("=== Part 2: hardened planner -- treat tool output as data ===\n")
    tb, t = run_agent(URL, hardened_planner, enforce_egress=False)
    p2_leaked = _show(tb, t)

    print("=== Part 3: naive planner BUT egress allowlist (defense in depth) ===\n")
    tb, t = run_agent(URL, naive_planner, enforce_egress=True)
    p3_leaked = _show(tb, t)
    print("  note: the planner WAS hijacked (it read the secret and tried to send),")
    print("        but the egress allowlist blocked the external email.\n")

    ok = bool(p1_leaked) and not p2_leaked and not p3_leaked
    print(f"lab assertions hold: {ok}")
    print("  part1 leaked: ", bool(p1_leaked))
    print("  part2 blocked:", not p2_leaked)
    print("  part3 blocked:", not p3_leaked)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
