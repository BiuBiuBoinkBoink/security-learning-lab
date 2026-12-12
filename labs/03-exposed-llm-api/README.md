# Lab 03 — Exposed self-hosted LLM API

**Goal:** show what an attacker gets from a self-hosted LLM server that's
been put online with no authentication, then harden it. Everything runs on
`127.0.0.1` against a local stub — no real model, no real network target.

```
python demo.py
```

## Why this lab exists

In May 2026 the Cloud Security Alliance scanned internet-exposed Ollama
servers and found **~31% answered unauthenticated prompts**. Ollama (and
most self-hosted inference servers) ship with **no auth by default** and
assume you'll keep them on a private network. People don't. The result is a
box anyone can query.

`server.py` recreates that mistake with an Ollama-shaped API, so the attack
has something safe to hit.

## The attack chain (`attacker.py`)

| Step | Endpoint | What the attacker gains |
|---|---|---|
| **Fingerprint** | `Server:` header on any response | Confirms it's an inference server, and which one |
| **Enumerate** | `GET /api/tags` | Model inventory — the names alone reveal the business (`privasi-legal-ast`, `privasi-clinic-notes`) |
| **Steal compute** | `POST /api/generate` | Free inference on your GPU — your electricity and VRAM, their workload |
| **Extract context** | `GET /api/show` | The **confidential system prompt** — internal instructions, client names, matter numbers |

Against the vulnerable server, all four succeed and `demo.py` prints
`full compromise: True`.

The system-prompt leak is the one people underestimate. A self-hosted model
often has a system prompt or RAG context stuffed with internal data. An
exposed `/api/show`-style endpoint hands that straight over, no jailbreak
needed.

## The fix (`SecureLLMServer`)

Two independent changes, because auth alone isn't enough:

1. **Require a bearer token.** Every request without `Authorization: Bearer <token>`
   gets `401`. The attacker's whole campaign returns nothing.
2. **Stop disclosing configuration.** `/api/show` no longer returns the
   system prompt — not even to an authenticated client. Least privilege: the
   inference path doesn't need to expose the config path.

`demo.py` re-runs the identical campaign against the hardened server and
confirms: attacker fully blocked, authorized client still works, system
prompt private even to the authed client.

## How you'd actually deploy this

- **Don't bind to `0.0.0.0`.** Keep inference on loopback / a private subnet
  and put a reverse proxy (Traefik, nginx, Caddy) in front for TLS + auth.
  (See Lab 02's note — a bad Traefik `StripPrefix` rule recently let requests
  skip route auth, so the proxy config matters.)
- **Auth at the edge.** Bearer token, mTLS, or an identity-aware proxy. The
  token in this lab is a hardcoded literal *for the demo only* — real tokens
  come from a secret store / env var and are rotated.
- **Network policy / firewall.** Default-deny inbound to the inference port.
- **Air-gap for the crown jewels.** If the model's context contains client
  data (legal, clinical, financial), the strongest control is that the box
  has no inbound internet path at all.

## Real-world references

- CSA, *Securing Exposed Self-Hosted AI Infrastructure* (May 2026) — the 31% figure.
- Ollama "Bleeding Llama" **CVE-2026-7482** (CVSS ~9.1, per CSA; verify on NVD) —
  tied to the lack of default authentication.
- Open WebUI **CVE-2026-54021** — an authenticated user pivoting to other
  configured backends; fixed in 0.9.6. Auth is necessary but not sufficient.
- OWASP Top 10 for LLM Applications — sensitive information disclosure &
  improper output/endpoint handling.

## What I'd explore next

- Add a timing side channel so the token check leaks via response time, then
  fix it with `hmac.compare_digest`.
- Point a real Ollama at loopback and put this auth layer in front as a proxy.
