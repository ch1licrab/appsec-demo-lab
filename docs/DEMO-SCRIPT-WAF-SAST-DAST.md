# Demo script: one bug, four tools (WAF, SAST, DAST, WAF rule)

**Story (about 12 minutes):** the WAF spots attack traffic against the storefront. Code scanning finds the exact line that makes it possible. Dynamic testing proves it is exploitable on the running app. A WAF rule then blocks it while the developers fix the code.

**Flaw used:** W01, SQL injection in `GET /search?q=` (`web/app.py`, tagged `[VULN-W01]`). It is the simplest flaw to explain, it shows in all three tool types, and one request dumps every password.

**Honesty rules** (same as the playbook): show a tool "detecting" something only if a real scan has confirmed it (see `VULNERABILITIES.md`). Rehearse once with your actual products before showing a prospect. Anything marked *product-dependent* below is a placeholder for what your tools really do.

## Flow at a glance

```mermaid
sequenceDiagram
  autonumber
  actor A as Attacker
  participant W as WAF (log-only)
  participant S as Storefront /search?q=
  participant SA as SAST
  participant D as DAST
  actor Y as You

  rect rgb(253,231,239)
  Note over A,Y: Beat 1 - WAF sees the attack
  A->>W: 5 attack requests (SQLi x4, XSS x1)
  W->>S: forwarded, not blocked
  S-->>W: 200 OK + password dump
  W->>Y: alert: SQLi on /search, q
  end
  rect rgb(232,240,253)
  Note over A,Y: Beat 2 - SAST finds the line
  SA->>SA: scan web/app.py
  SA->>Y: CWE-89 in search(): q to string-built SQL to execute
  end
  rect rgb(232,240,253)
  Note over A,Y: Beat 3 - DAST proves it
  D->>W: 3 injection probes on q
  W->>S: forwarded
  S-->>D: error leaked, rows differ, marker shown
  D->>Y: CONFIRMED 3/3
  end
  rect rgb(240,234,253)
  Note over A,Y: Beat 4 - WAF rule
  Y->>W: rule: /search + q + SQLi = block 403
  end
  rect rgb(253,231,239)
  Note over A,Y: Beat 5 - replay
  A->>W: replay the attack
  W-->>A: 403 (app never sees it)
  D->>W: re-run the DAST test
  W-->>D: 403: BLOCKED (normal search still 200)
  Y->>S: ship parameterized query (permanent fix), rescan
  end
```

## Before the demo

1. Lab up and healthy: `docker compose up -d --build && python3 scripts/verify.py` (expect all PASS).
2. WAF in front of the storefront, **in detect/log-only mode** with no custom rules yet. Managed WAFs often ship generic SQLi rules; if yours blocks in step 1, the "before" picture is lost, so switch that rule group to log-only for the demo.
3. SAST has the repo connected and a scan has run (so results are ready, not live). DAST can reach the storefront.
4. Set `export WEB_URL=http://<waf-address>` for the helper. Without a WAF, leave it unset and it hits `127.0.0.1:8080`.

The helper is `scripts/demo_sqli_story.py`: `attack` sends the traffic, `confirm` runs the DAST-style test.

## Beat 1: The WAF sees an attack (2 min)

**Say:** "Someone is probing our store. The WAF is watching the traffic."

**Do:** `python3 scripts/demo_sqli_story.py attack`

**Show:** the WAF event log: five requests to `/search`, four of them SQL injection (tautology, UNION, lone quote, stacked query) and one XSS. The attacker gets HTTP 200 back on each, because the WAF is only detecting.

**Say:** "The WAF tells us *that* we're being attacked and *where* (`/search`, parameter `q`). It can't tell us why this page is weak or how to fix it."

## Beat 2: SAST finds the line of code (3 min)

**Say:** "Now the code side. Same endpoint, what's wrong in the source?"

**Show:** the SAST finding for `web/app.py` in the `search()` function (line starting `sql = "SELECT ... LIKE '%" + q + "%'"`):
- Source: `request.args.get("q")`
- Sink: `db().execute(sql)` with the value concatenated into the query
- Class: SQL injection, CWE-89

**Say:** "Request parameter straight into a string-built query. This is what the WAF traffic was targeting. The developer fix is one line: a parameterized query, `execute("... LIKE ?", (f"%{q}%",))`."

*Product-dependent:* whether your SAST flags this (and the XSS on the same route) is in the catalogue as "to validate". Confirm before the demo.

## Beat 3: DAST proves it on the running app (3 min)

**Say:** "A code finding can be a false alarm. Let's prove it against the live app."

**Show:** the DAST scanner generating and running a test for the `q` parameter on `/search`. If your DAST can take an input from SAST or the WAF log, feed it that route and parameter; otherwise point it at `/search`. *Product-dependent.*

**Fallback or side-by-side:** run the equivalent test yourself:

```
python3 scripts/demo_sqli_story.py confirm
```

Expected output against the unprotected lab:

```
  [VULNERABLE] error-based: a lone quote leaks the SQL
  [VULNERABLE] boolean-based: OR 1=1 widens results
  [VULNERABLE] union-based: attacker row appears in the page
CONFIRMED: 3/3 injection techniques work on /search?q
```

**Say:** "Three independent techniques work. Code said it might be exploitable, the live test says it is, and the WAF log says someone is already trying it. Now it is a confirmed, prioritized fix."

## Beat 4: The WAF gets a rule (2 min)

**Say:** "The fix takes a code change and a release. Until then, we block it at the edge. This is a virtual patch."

**Do:** create a rule scoped to the flaw, not a blanket policy:
- Match: path `/search`, parameter `q`, SQL injection pattern
- Action: block (403), log
- Leave other paths untouched

*Product-dependent:* if your platform can create this rule from the DAST or SAST finding, show that click. If not, create it by hand in the WAF console. Portable reference in ModSecurity/Coraza syntax (not run against a live engine here, so test it first):

```
SecRule REQUEST_URI "@beginsWith /search" \
  "id:100001,phase:2,deny,status:403,log,msg:'SQLi on /search q (virtual patch for W01)',chain"
  SecRule ARGS:q "@detectSQLi" "t:none"
```

## Beat 5: Replay, now blocked (2 min)

**Do:** the same two commands again, with the rule live:

```
python3 scripts/demo_sqli_story.py attack
python3 scripts/demo_sqli_story.py confirm
```

**Show:** the injection requests return 403. `confirm` prints `BLOCKED: all four injection probes were rejected ... Baseline search still HTTP 200`, and the WAF log shows the blocks with the rule ID. A normal search (`/search?q=jacket`) still works.

The XSS request in `attack` is **not** blocked by this rule. Use that on purpose: "the rule is scoped to this flaw, so XSS is a separate finding and a separate rule."

**Close:** "WAF saw it, SAST located it, DAST proved it, the WAF rule contained it. The permanent fix is the parameterized query. The rule buys the time to ship it, and a rescan afterwards closes the loop."

## Dry-run result

I ran the helper against the lab natively: unprotected it prints `CONFIRMED: 3/3` (exit code 1); behind a throwaway proxy that blocked SQL injection on `/search` it prints `BLOCKED` (exit code 0) while normal searches still returned 200. The Docker build and a real WAF and scanners were not part of that check.

## Reset and cleanup

`docker compose restart` resets app data. Remove the demo WAF rule (or switch to log-only) before the next demo so Beat 1 shows traffic again.
