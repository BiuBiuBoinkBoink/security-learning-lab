# security-learning-lab

[![CI](https://github.com/BiuBiuBoinkBoink/security-learning-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/BiuBiuBoinkBoink/security-learning-lab/actions/workflows/ci.yml)

Hands-on, runnable demos from working through security and pentesting concepts.
Each lab builds a thing, breaks it, and then fixes it, with a write-up explaining why.
I used [aw-junaid/Hacking-Tools](https://github.com/aw-junaid/Hacking-Tools) as a
jumping-off point for what to learn next.

## Labs

| # | Lab | What it shows |
|---|---|---|
| 01 | [Symmetric ciphers](labs/01-symmetric-ciphers/) | AES vs 3DES vs Blowfish; why a wrong CBC IV breaks only the first block |
| 02 | [CBC padding oracle attack](labs/02-cbc-padding-oracle/) | Decrypting AES-CBC with **no key** from a one-bit padding leak, and how AES-GCM stops it |
| 03 | [Exposed LLM API](labs/03-exposed-llm-api/) | Looting an unauthenticated self-hosted LLM server (models, free compute, leaked system prompt), and hardening it |
| 04 | [Prompt injection](labs/04-prompt-injection/) | Hijacking a tool-calling agent with instructions hidden in fetched content, and two defense layers that stop it |
| 05 | [JWT attacks](labs/05-jwt-attacks/) | Forging admin tokens via `alg:none` and weak-secret cracking, and the server-side checks that stop both |
| 06 | [ICS network segmentation](labs/06-network-segmentation/) | An attacker pivoting from an office PC to a water-plant PLC, and the Purdue-zone segmentation that stops it |
| 07 | [SQL injection](labs/07-sql-injection/) | Auth bypass and UNION-based data theft via string-built SQL, and the parameterized queries that stop both |

## Quick start

```
pip install -r requirements-dev.txt
python labs/02-cbc-padding-oracle/padding_oracle.py
pytest
```

Every lab runs offline against local, in-process targets. CI lints with ruff, runs
the test suite on Python 3.10–3.13 and runs every lab end to end.

## Disclaimer

For education only. Every attack here targets code in this repo. Don't point these
techniques at systems you don't own or have written permission to test.
