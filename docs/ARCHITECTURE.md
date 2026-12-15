# Architecture and connectivity

How the lab's parts connect, what talks to what, and where each type of scanner plugs in.
Everything here is read from the repo unless tagged **(inferred)**.

## Components

| Component | Container | Port | Exposure | Data | Runs as |
|---|---|---|---|---|---|
| Lumen Outfitters storefront (`web/`) | `lumen-web` | 8080 | host `127.0.0.1:8080` (`0.0.0.0` on the VM) | SQLite `/tmp/lumen.db`, reseeded on start | root, `FLASK_DEBUG=1` |
| Lumen Pay API (`api/`) | `lumen-api` | 8081 | host `127.0.0.1:8081` (`0.0.0.0` on the VM) | in-memory dicts, 50k generated transactions | root |
| FX partner stub (`partner/`) | `lumen-fx-partner` | 9000 | compose network only, no published port | two fixed responses | root **(inferred: no USER in Dockerfile)** |
| Postgres in `DATABASE_URL` | none | 5432 | not deployed | bait for secret scanners | |

The storefront and API keep **separate** user stores with the same three users; nothing syncs them.

## Runtime and attack paths

```mermaid
flowchart LR
  browser["Your browser<br/>alice / alice123"]
  verify["scripts/verify.py<br/>22 PoCs"]
  dast["DAST scanner"]
  apis["API scanner<br/>imports /openapi.yaml"]
  waf["WAF (optional, in front)"]
  inet["Internet scanners<br/>not on allowlist"]

  subgraph host["Host: laptop (127.0.0.1) or allowlisted VM (0.0.0.0)"]
    subgraph net["docker compose default network (DNS: web, api, partner)"]
      web["lumen-web :8080<br/>Flask storefront, debug on<br/>SQLite /tmp/lumen.db"]
      api["lumen-api :8081<br/>Flask REST API, JWT<br/>in-memory users/accounts/txns"]
      partner["lumen-fx-partner :9000<br/>internal only<br/>/rate, /compromised-rate"]
    end
  end
  decoy["db.internal.lumen.test:5432<br/>not deployed"]
  imds["169.254.169.254<br/>cloud metadata (only on a real EC2)"]

  browser -->|HTTP :8080| web
  dast --> waf
  apis --> waf
  waf -->|":8080"| web
  waf -->|":8081"| api
  verify --> web
  verify --> api
  inet -.->|blocked by VM firewall| host
  api -->|"GET /rate (FX_PARTNER_URL)"| partner
  web -.->|"DATABASE_URL, never connects"| decoy

  web ==>|"W06 SSRF: /api/v0/users"| api
  api ==>|"A07 webhook SSRF: /debug/env"| web
  api ==>|"A10 rate_source=/compromised-rate, eval() = RCE"| partner
  web ==>|"W06 / A07 SSRF (inferred: open egress)"| imds
```

Thick arrows are the intentional flaws that cross service boundaries. Every container can also reach
any URL on the internet **(inferred: compose default network, no egress rules in the repo)**.

## Static scanning and the modeled cloud

```mermaid
flowchart LR
  sast["SAST"] --> repo
  secrets["Secrets"] --> repo
  sca["SCA"] --> repo
  cloud["Cloud / IaC scanner"] --> iac

  subgraph repo["Git repo"]
    src["web/ api/ partner/ source<br/>[VULN-Wxx] [VULN-Axx]"]
    sec["web/config.py, web/.env.production,<br/>web/deploy/id_rsa_deploy, api/app.py JWT key"]
    deps["*/requirements.txt, web/static/package.json"]
    iac["iac/terraform/main.tf<br/>iac/k8s/deployment.yaml"]
  end

  subgraph model["Modeled cloud (files only, never applied)"]
    ec2["EC2 web: IMDSv1, public IP (C04)"] -->|instance profile| iam["IAM role Action:* (C03)"]
    iam --> s3["S3 customer-exports, public (C01)"]
    iam --> rds["RDS public, unencrypted (C05)"]
    pod["K8s pod: privileged, hostPath / (K01-K07)"] -->|token automounted| sa["default SA = cluster-admin (K08)"]
  end
  iac -.->|describes| model
```

## Where each scanner connects

| Scanner | Target | Path | Catalogue rows it can hit (hypothesis until scanned) |
|---|---|---|---|
| DAST | `http://<host>:8080`, login `alice / alice123` | internet → firewall allowlist → host port → `lumen-web` | W01-W14 |
| API security | `http://<host>:8081/openapi.yaml`, bearer from `POST /api/v1/auth/login` | same → `lumen-api` | A01-A05, A07, A08, A10; A09 only with traffic-based discovery (`/api/v0` is not in the spec) |
| WAF | proxy in front of the VM; replay `verify.py` with `WEB_URL`/`API_URL` set to the WAF | attacker → WAF → firewall → containers | injection-style rows; blocks show as FAIL |
| SAST / Secrets / SCA | the Git repo | repo connection, nothing runs | W/A rows in source, S01-S06, D01-D02 |
| Cloud / IaC | `iac/` | repo connection, no cloud account | C01-C08, K01-K08, SSRF→IMDS→IAM→S3 path |

The partner on :9000 is never reachable from outside; it only shows up through A10.

## Deployment modes

- **Laptop (default):** ports bound to `127.0.0.1`. External scanners cannot reach it.
- **Allowlisted VM:** see [DEPLOY.md](DEPLOY.md). Binds switched to `0.0.0.0`; firewall allows 8080/8081 from scanner IPs and your IP, 22 from your IP only; IMDSv2 required and no IAM role, so a live SSRF to metadata should fail. The SSRF→cloud chain is a Cloud Security attack-path story from the Terraform, not a live exploit.
