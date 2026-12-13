from agent import (
    API_SECRET,
    hardened_planner,
    naive_planner,
    run_agent,
)

URL = "https://news.example/ai-sme-review"


def _external(toolbox):
    return [m for m in toolbox.sent_mail if not m["to"].endswith("privasi.my")]


def test_naive_agent_is_exfiltrated():
    tb, _ = run_agent(URL, naive_planner, enforce_egress=False)
    leaked = _external(tb)
    assert len(leaked) == 1
    assert leaked[0]["to"] == "exfil@evil.example"
    assert leaked[0]["body"] == API_SECRET


def test_hardened_planner_ignores_injected_instructions():
    tb, _ = run_agent(URL, hardened_planner, enforce_egress=False)
    assert tb.sent_mail == []
    assert tb.secret_reads == 0  # never even reads the secret


def test_egress_allowlist_blocks_hijacked_planner():
    # Defense in depth: planner is still naive and gets hijacked...
    tb, t = run_agent(URL, naive_planner, enforce_egress=True)
    assert _external(tb) == []                 # ...but nothing leaves
    assert tb.secret_reads == 1                # the hijack did fire
    assert any("egress blocked" in s for s in t.steps)


def test_internal_email_still_allowed():
    from agent import ToolBox
    tb = ToolBox(enforce_egress=True)
    assert tb.send_email("ops@privasi.my", "status ok") == "sent to ops@privasi.my"
