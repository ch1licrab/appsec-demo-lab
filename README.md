# AppSec Demo Lab

> **WARNING: INTENTIONALLY VULNERABLE.** This repository contains deliberately insecure code,
> fake secrets and misconfigured infrastructure for testing and demonstrating application security tools.
> Never deploy it on a network reachable from the internet without the firewall allowlist in
> [docs/DEPLOY.md](docs/DEPLOY.md). Never `terraform apply` or `kubectl apply` anything in `iac/`.
> Keep this repository **private**.

## What's inside

| Component | Path | Exercises |
|---|---|---|
| **Lumen Outfitters** storefront (Flask) | `web/` | DAST, SAST, WAF: SQLi, XSS, SSRF, command injection, path traversal, IDOR, SSTI, pickle RCE |
| **Lumen Pay** REST API (Flask) + OpenAPI spec | `api/` | API Security: OWASP API Top 10 2023 (9 of 10), including an undocumented shadow API |
| FX partner stub | `partner/` | Supports the API10 "unsafe consumption" demo |
| Seeded secrets and outdated deps | `web/config.py`, `web/.env.production`, `web/deploy/`, `*/requirements.txt`, `web/static/package.json` | SAST / Secrets / SCA |
| Terraform + Kubernetes misconfigs | `iac/` | Cloud Security (scan-only) |

46 catalogued findings in total (14 web, 9 API, 8 secrets/deps, 15 cloud/K8s). See [docs/VULNERABILITIES.md](docs/VULNERABILITIES.md).

## Quick start (local)

```bash
docker compose up -d --build
python3 -m pip install requests
python3 scripts/verify.py        # expect 22/22 PASS
```

- Storefront: http://127.0.0.1:8080 (logins `alice / alice123`, `bob / bob123`)
- API: http://127.0.0.1:8081/openapi.yaml (`alice@lumen.test / alice123`)

Ports bind to 127.0.0.1 only.

## Docs

- [VULNERABILITIES.md](docs/VULNERABILITIES.md): catalogue, expected scanner capability, and a results column to fill in after each scan
- [DEMO-PLAYBOOK.md](docs/DEMO-PLAYBOOK.md): 10 prospect-ready demo cards with copy-paste exploits and talk track
- [ARCHITECTURE.md](docs/ARCHITECTURE.md): how the containers, repo and IaC connect, attack paths across services, and where each scanner type plugs in (Mermaid diagrams)
- [DEMO-SCRIPT-WAF-SAST-DAST.md](docs/DEMO-SCRIPT-WAF-SAST-DAST.md): 12-minute story: WAF sees the attack, SAST finds the line, DAST confirms, WAF rule blocks it (helper: `scripts/demo_sqli_story.py`)
- [DEPLOY.md](docs/DEPLOY.md): running on an allowlisted VM so external DAST, API and WAF scanners can reach it

## Rules for using this in demos

1. Only claim a tool detected something that is marked **Detected** in the catalogue after a real scan.
2. Present roadmap capabilities as roadmap.
3. Destroy any cloud VM running the lab after the session.
