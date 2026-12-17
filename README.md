# Aegis Labyrinth (Enterprise v2) — AI Agent Detection & Deception Platform

**Aegis Labyrinth** is a multi-tenant AI agent security platform that detects autonomous infiltration attempts (browser-use / computer-use agents and API / MCP tool-calling agents) and automatically traps them inside stateful **distractions**—such as an unwinnable game promising `SYSTEM_ACTION_CODE` or an endless API attestation labyrinth—instead of issuing easy-to-evade `403` blocks.

## Enterprise Architecture

- **Persistent Multi-Tenant Core (`app/db.py`, `app/store.py`)**: SQLite (WAL mode) persistence for tenants, hashed API keys (`agis_live_...`), per-tenant detection policies, detection events, trap sessions, and immutable audit logs.
- **Hybrid Detection + Real Sliding-Window Rate Limiter (`app/detection.py`, `app/ratelimit.py`)**: Evaluates browser behavioral telemetry, automation runtime hooks, DOM honeypot clicks, privileged path probes, prompt-injection keywords, and real observed request burst rates per `(tenant_id, source_ip)`.
- **Reverse-Proxy Edge Protection (`app/proxy.py`)**: Route customer traffic via `/edge/{tenant_slug}/{path}`—legitimate users are proxied cleanly to `upstream_origin` (with optional JS sensor injection), while detected agents are diverted into **Vault-9** or the **Phantom API Labyrinth** at the edge without touching the customer's origin.
- **Customer SDKs (`sdk/`)**:
  - `sdk/aegis-sensor.js` (`/sdk/aegis-sensor.js`): Client-side behavioral sensor measuring pointer linearity, micro-tremor, click-to-center precision, action cadence variance, `webdriver` flags, and DOM canary traps.
  - `sdk/python/aegis_middleware.py`: Drop-in FastAPI/Starlette ASGI middleware with configurable timeout and fail-open behavior.
- **SIEM Integrations & Observability (`app/webhooks.py`, `app/exports.py`)**:
  - Signed HMAC-SHA256 webhook alerts (`X-Aegis-Signature`).
  - Forensic event exports in **JSON**, **CSV**, and **ArcSight CEF** (`/api/v1/exports/events`).
  - `/healthz`, `/readyz`, `/metrics` (Prometheus), and structured JSON logging with `X-Request-ID`.

## Running Locally

```powershell
cd C:\Users\lenovo\.gemini\antigravity\scratch\aegis-labyrinth
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` for the multi-tenant SOC dashboard.

## Deploying with Docker

```bash
cp .env.example .env
docker compose up --build -d
```

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
