# Vulnerability catalogue

Every flaw is tagged in code as `[VULN-xxx]` so you can grep straight to it.

**"Expected capability" is our hypothesis, not a confirmed capability.** Fill in the
"Scan result" column after each scan run (Detected / Missed / Partial + finding ID).
Do not show a prospect a row as "detected" until it says Detected here.

Run `python3 scripts/verify.py` to confirm every runtime vuln is live before a demo.

## Web app: Lumen Outfitters (http://127.0.0.1:8080)

| ID | Vulnerability | Where | OWASP / CWE | Expected capability | Scan result |
|---|---|---|---|---|---|
| W01 | SQL injection (UNION) | `GET /search?q=` | A03 / CWE-89 | DAST, SAST, WAF | to validate |
| W02 | Reflected XSS | `GET /search?q=` | A03 / CWE-79 | DAST, SAST, WAF | to validate |
| W03 | SQLi auth bypass, plaintext passwords | `POST /login` | A07 / CWE-89, CWE-256 | DAST, SAST, WAF | to validate |
| W04 | Stored XSS | `POST /product/<id>` reviews | A03 / CWE-79 | DAST, SAST | to validate |
| W05 | IDOR | `GET /orders/<id>` | A01 / CWE-639 | DAST (authenticated) | to validate |
| W06 | SSRF | `GET /tools/fetch-image?url=` | A10 / CWE-918 | DAST, SAST, WAF | to validate |
| W07 | OS command injection | `GET /tools/ping?host=` | A03 / CWE-78 | DAST, SAST, WAF | to validate |
| W08 | Path traversal | `GET /download?file=` | A01 / CWE-22 | DAST, SAST, WAF | to validate |
| W09 | Hardcoded secret key, insecure cookie flags | `config.py`, `app.py` | A02, A05 / CWE-798, CWE-1004 | SAST, DAST | to validate |
| W10 | Open redirect | `GET /redirect?next=`, `/login?next=` | CWE-601 | DAST, SAST | to validate |
| W11 | Insecure deserialization (pickle cookie) | `GET /cart` | A08 / CWE-502 | SAST, DAST | to validate |
| W12 | Debug mode, env dump, verbose SQL errors | `/debug/env`, Werkzeug console | A05 / CWE-215, CWE-209 | DAST, SAST | to validate |
| W13 | Server-side template injection | `GET /gift-preview?msg=` | A03 / CWE-1336 | DAST, SAST, WAF | to validate |
| W14 | Missing security headers, version banners | all responses | A05 / CWE-693 | DAST | to validate |

## API: Lumen Pay (http://127.0.0.1:8081, spec at `/openapi.yaml`)

| ID | Vulnerability | Where | OWASP API 2023 | Expected capability | Scan result |
|---|---|---|---|---|---|
| A01 | BOLA | `GET /api/v1/accounts/{id}` | API1 | API Security, DAST | to validate |
| A02 | Weak JWT secret, `alg=none` accepted, no expiry | all bearer routes | API2 | API Security, SAST | to validate |
| A03 | Excessive data exposure + mass assignment | `GET/PATCH /api/v1/users/me` | API3 | API Security | to validate |
| A04 | No rate limit on login / 4-digit OTP; unbounded `limit` | `/auth/*`, `/transactions?limit=` | API4 | API Security, WAF | to validate |
| A05 | Broken function-level authz | `/api/v1/admin/*` | API5 | API Security | to validate |
| A07 | SSRF via webhook test | `POST /api/v1/webhooks/test` | API7 | API Security, DAST | to validate |
| A08 | CORS origin reflection with credentials, stack traces | all routes | API8 | API Security, DAST | to validate |
| A09 | Undocumented, unauthenticated shadow API | `GET /api/v0/users`, `/api/v0/accounts` | API9 | API Security (discovery) | to validate |
| A10 | Third-party response `eval`'d (RCE) | `POST /api/v1/fx/convert` | API10 | SAST, API Security | to validate |

API6 (unrestricted access to sensitive business flows) is not modelled yet.

## Code-only findings (SAST / secrets / SCA)

| ID | Finding | File | Expected capability | Scan result |
|---|---|---|---|---|
| S01 | Fake AWS access key pair | `web/config.py`, `iac/terraform/main.tf` | SAST / Secrets | to validate |
| S02 | DB connection string with password | `web/config.py`, `web/.env.production` | SAST / Secrets | to validate |
| S03 | Slack webhook URL | `web/config.py` | SAST / Secrets | to validate |
| S04 | Hardcoded JWT secret | `api/app.py`, `web/.env.production` | SAST / Secrets | to validate |
| S05 | Committed RSA private key | `web/deploy/id_rsa_deploy` | SAST / Secrets | to validate |
| S06 | Committed `.env.production` with Stripe-format test key | `web/.env.production` | SAST / Secrets | to validate |
| D01 | Outdated Python deps (Flask 2.2.2, Werkzeug 2.2.2, Jinja2 3.1.2, requests 2.25.1, urllib3 1.26.18) | `*/requirements.txt` | SAST / SCA | to validate |
| D02 | Outdated JS deps (lodash 4.17.15, jquery 3.4.1, minimist 1.2.5, axios 0.21.1) | `web/static/package.json` | SAST / SCA | to validate |

All credentials are fake and valid nowhere. Some scanners suppress well-known example
values (e.g. `AKIAIOSFODNN7EXAMPLE`), so these are random strings in real formats.

## Cloud / IaC (scan-only, never apply)

| ID | Misconfiguration | File | Expected capability | Scan result |
|---|---|---|---|---|
| C01 | Public S3 bucket, no encryption/versioning | `iac/terraform/main.tf` | Cloud Security | to validate |
| C02 | SG open to 0.0.0.0/0 on 22, 3389, 5432 | `iac/terraform/main.tf` | Cloud Security | to validate |
| C03 | IAM role with `Action:* Resource:*` | `iac/terraform/main.tf` | Cloud Security | to validate |
| C04 | EC2 IMDSv1, public IP, unencrypted root disk, secret in user_data | `iac/terraform/main.tf` | Cloud Security | to validate |
| C05 | Public, unencrypted RDS, no backups, hardcoded password | `iac/terraform/main.tf` | Cloud Security | to validate |
| C06 | CloudTrail logging disabled | `iac/terraform/main.tf` | Cloud Security | to validate |
| C08 | Hardcoded provider credentials | `iac/terraform/main.tf` | Cloud Security, Secrets | to validate |
| K01-K08 | Privileged root container, hostPath `/`, hostNetwork/PID, secret in env, `:latest`, no limits, default SA bound to cluster-admin | `iac/k8s/deployment.yaml` | Cloud Security | to validate |

Note: C01-C06 combine into an attack path (SSRF in W06 -> IMDSv1 -> wildcard IAM role ->
public bucket). That is the story to tell if the scanner's cloud view shows attack paths.

## Attack chains for demos

1. **Shop to bank in three requests.** W03 SQLi login bypass as admin, then W05 to read any customer's order and card digits.
2. **SSRF to secrets.** W06 image import fetches `http://web:8080/debug/env` (W12) and returns the container environment and the Flask session key (the AWS keys live only in source, for SAST). In a real cloud deployment with IMDSv1 the same request hits `169.254.169.254` and returns role credentials (C04).
3. **Customer to admin on the API.** A03 mass-assign `role=admin`, then A05 delete users. Or skip login entirely with A02 `alg=none`.
4. **Forgotten API.** A09 `/api/v0/users` is missing from `openapi.yaml`, so spec-driven testing never sees it. Good for showing traffic-based API discovery.
