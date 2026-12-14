# Lab 07 — SQL injection: auth bypass & data exfiltration

**Goal:** break a login and steal a user table from a web app that builds SQL
by string concatenation, then show the same features immune to it once the
queries are parameterized. Stdlib `sqlite3`, in-memory, deterministic.

```
python demo.py
```

## The root cause

`VulnerableApp` builds its queries like this:

```python
query = f"SELECT ... WHERE username = '{username}' AND password = '{password}'"
```

User input becomes part of the SQL *command*, so input that contains SQL
syntax changes what the query does. That's the whole bug class.

## Attack 1 — authentication bypass

Log in with username `admin' --` and any password. The query becomes:

```sql
SELECT username, role FROM users WHERE username = 'admin' --' AND password = '...'
```

`--` comments out the password check. The app returns the admin row → logged in
as admin with no valid credentials. (`' OR '1'='1` is the other classic: it
makes the `WHERE` always true.)

## Attack 2 — UNION-based exfiltration

The product search runs `... WHERE name LIKE '%<term>%'`. Feed it:

```
' UNION SELECT username, api_token FROM users --
```

The search now returns product rows **plus every user's API token**. A search
box becomes a dump of the credentials table. In the demo it walks out with
`sk-live-admin-4471` and `sk-live-user-9a1e`.

## The fix — parameterized queries

`SecureApp` runs the identical features with bound parameters:

```python
db.execute("SELECT ... WHERE username = ? AND password = ?", (username, password))
```

Now the database treats `username`/`password` strictly as **values**. The
injection strings are looked up as literal usernames and product names, match
nothing, and both attacks return nothing — while valid logins and searches
still work.

### What is *not* the fix

- **"Escaping quotes" / blocklisting `--`, `UNION`, etc.** Brittle and bypassable.
  Parameterization is the fix; a quote in a real name (`O'Brien`) then just works,
  as the demo shows.
- **Input validation** is good defense in depth (and necessary where identifiers,
  not values, are dynamic — those can't be bound and need an allowlist), but it
  is not a substitute for parameterized queries.

### Defense in depth

- **Least privilege DB account** — the app's DB user shouldn't be able to read
  other tables or run DDL, so a UNION reaches less.
- **Don't store plaintext secrets** — see Lab 05; this table holds plaintext
  only to make the exfil obvious.
- Use an ORM or query builder that parameterizes by default.

## Real-world references

- OWASP Top 10 **A03:2021 – Injection**; OWASP SQL Injection Prevention Cheat Sheet.
- CWE-89. Still routinely in CISA KEV via injectable appliances and CMS plugins.

## Ties to the rest of the repo

- Same lesson as **Lab 04** (prompt injection) one layer down: never let
  untrusted input cross from *data* into the *command/instruction* channel.
  SQLi is the database version of exactly that confusion.

## What I'd explore next

- Blind / boolean-based injection where there's no visible output, inferring
  data one bit at a time from response differences.
- A time-based variant, and why least-privilege + a WAF only raise the bar.
