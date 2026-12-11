# MedSec Lab

Defensive demonstration of authenticated device telemetry with HMAC-SHA256, freshness validation and replay prevention.

**Status:** Educational engineering prototype using synthetic data only. AI-assisted implementation; review before claiming independent authorship. Not clinically validated or suitable for patient care or safety-critical deployment.

## Quick start

```bash
python -m venv .venv
# Activate the environment, then:
python -m pip install -r requirements.txt
python main.py
python -m unittest -v
```

## Architecture and methods

Per-device secret → canonical JSON → HMAC → timestamp and signature validation → thread-safe nonce cache. Threat model: tampering, unknown senders and replay in one receiver process. HMAC does not encrypt data. Production requires TLS, key rotation, secure provisioning, persistent anti-replay state and bounded resource use. Synthetic local traffic only.

## Validation

Automated checks in test_main.py; CI uses Python 3.11. Synthetic experiments are not evidence of clinical performance.

## Next steps

Validate on appropriately licensed real-world data or hardware, document failure modes and verify security and performance. Never commit patient data or secrets.
