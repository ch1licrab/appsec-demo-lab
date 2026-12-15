# Deploying for external DAST / WAF / API scans

Cloud-hosted scanners run outside your laptop, so they need a reachable target. Run the lab on a
throwaway VM that **only** the scanner's egress IPs and your own IP can reach.

> A vulnerable app reachable from the internet gets found by mass scanners within hours.
> W07, W11, W13 and A10 give remote code execution. Treat the VM as already compromised:
> no real credentials on it, no peering to anything that matters, delete it after use.

## 1. Get the allowlist

- Scanner egress IPs: get these from your scanning platform's documentation or support.
- Your IP: `curl -s https://checkip.amazonaws.com`

## 2. Create the VM (any cloud)

- Smallest Linux VM (1 vCPU / 2 GB is enough), Ubuntu 24.04, own VPC or project, **no IAM role / service account attached**.
- Inbound firewall: allow TCP 8080 and 8081 **only** from the allowlist; SSH (22) only from your IP. Deny everything else.
- AWS: require IMDSv2 (`http_tokens = required`) so the SSRF demo can't reach real metadata credentials. Demo IMDSv1 with the Terraform files instead.

## 3. Install and start

```bash
sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2 git
git clone <this repo> && cd appsec-demo-lab
# Publish on all interfaces: the cloud firewall is now the only control
sed -i 's/127.0.0.1:808/0.0.0.0:808/' docker-compose.yml
sudo docker compose up -d --build
python3 -m pip install requests && python3 scripts/verify.py
```

## 4. Verify the firewall from outside

From a machine that is *not* on the allowlist (e.g. phone hotspot): `curl -m 5 http://<vm-ip>:8080` must time out. If it loads, stop and fix the firewall before scanning.

## 5. Point the scanner at it

- DAST: `http://<vm-ip>:8080`. For authenticated scans use `alice / alice123` (form login at `/login`).
- API Security: import `http://<vm-ip>:8081/openapi.yaml`. Login: `POST /api/v1/auth/login` with `alice@lumen.test / alice123`, bearer token.
- SAST / Secrets / Cloud Security: connect the GitHub repo.
- WAF: put the WAF in front of the VM (per your WAF's onboarding), then replay `scripts/verify.py` with `WEB_URL`/`API_URL` set to the WAF address. Expect FAILs where the WAF blocks; that is the demo.

## 6. Tear down

Destroy the VM after each demo session. `docker compose restart` resets app data between runs.
