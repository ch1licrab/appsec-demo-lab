# INTENTIONALLY VULNERABLE: hardcoded secrets for SAST / secret-scanning demos.
# [VULN-S01..S04] None of these credentials are real or valid anywhere.

FLASK_SECRET_KEY = "lumen-dev-secret-change-me"

# Fake AWS key pair (random, non-functional). Format matches real keys so scanners fire.
AWS_ACCESS_KEY_ID = "AKIA4LUMENDEMO7Q2XWZ"
AWS_SECRET_ACCESS_KEY = "q8Vb3LkP0zR7tYw2NcXe5HjM9sDf1GaU6iOp4KlZ"

DATABASE_URL = "postgresql://lumen_admin:Sup3rS3cretDBPass!@db.internal.lumen.test:5432/shop"

SLACK_WEBHOOK = "https://hooks.slack.com/services/T0LUMEN00/B0DEMO000/abcdefghijklmnopqrstuvwx"
