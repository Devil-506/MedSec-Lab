# MedSec Lab

Defensive demonstration of authenticated device telemetry with HMAC-SHA256, freshness validation and replay prevention.

[![Tests](https://github.com/Devil-506/MedSec-Lab/actions/workflows/tests.yml/badge.svg)](https://github.com/Devil-506/MedSec-Lab/actions/workflows/tests.yml)

## Can concurrent copies of a signed message pass verification twice?

The local receiver accepted one of 32 concurrent submissions of the same valid message. The test also checks expiry and capacity limits. The optional SQLite receiver covers persistence across restarts. Message authentication alone leaves payload contents visible.

[Validation results](docs/validation.json) · [Experiment code](validation.py) · [Core implementation](main.py)

![Expected and observed verification outcomes for signed synthetic messages](docs/dashboard.png)

## Run the dashboard

From the repository root, use Python 3.11 or 3.12 in a virtual environment.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dashboard.txt
python -m streamlit run dashboard.py
```

On Windows PowerShell, activate with `.\.venv\Scripts\Activate.ps1`. Open the local URL printed by Streamlit and select **Run verification suite**. The dashboard uses synthetic inputs and needs no credentials.

## How it works

```mermaid
flowchart LR
    N0["Synthetic message"]
    N1["HMAC and freshness checks"]
    N2["Bounded replay cache"]
    N3["Accept or reject"]
    N0 --> N1 --> N2 --> N3
```

Per-device secret → canonical JSON → HMAC → timestamp and signature validation → thread-safe nonce cache. Threat model: tampering, unknown senders and replay in one receiver process. HMAC does not encrypt data. Production requires TLS, key rotation, secure provisioning, persistent anti-replay state and bounded resource use. Synthetic local traffic only.

## Compare your run with the published results

Open **Engineering evidence** to inspect the saved measurements. Select **Run extended validation** to calculate a fresh set under the same conditions. The table shows both runs and their signed differences. Select **Export measurements CSV** to save the comparison. Checks use 1 for pass and 0 for failure.

## Reproduce the validation

Hardened the replay cache with bounded capacity, heap-based expiry, strict hexadecimal nonce/signature validation and a maximum canonical body size. The validation suite checks 32 concurrent duplicate submissions, expiry, capacity exhaustion and malformed messages. This does not provide encryption or distributed replay protection.

```bash
python -m unittest -v
python -m unittest dashboard_checks -v
python validation.py
```

The [saved report](docs/validation.json) comes from a local run with Python 3.12.14 on x86-64 Linux. Results can vary with hardware and library versions. The screenshot shows the interactive demo, which can use different settings from the validation script.

## Durable local anti-replay demonstration

Adds optional SQLite replay storage with atomic nonce claims, expiry, capacity limits, clock-rollback rejection and fail-closed database errors. Tests cover simultaneous submissions across receiver instances and restart persistence. It is an educational local mechanism, not a distributed security architecture; protect the database and signing keys separately. No external traffic or attack is performed.

## Scope and development

This educational prototype was developed with AI assistance. It has no clinical validation and should never guide patient care or safety-critical decisions. See the [security notes](SECURITY.md).

To run the dashboard in Docker, build with `docker build -f Dockerfile.dashboard -t medtech-dashboard .` and start with `docker run --rm -p 127.0.0.1:8501:8501 medtech-dashboard`. Open http://127.0.0.1:8501.
