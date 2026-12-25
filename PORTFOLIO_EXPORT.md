# Aegis Labyrinth

## 1. Project Name & One-Line Pitch
**Aegis Labyrinth** is a multi-tenant AI-agent detection and deception platform that identifies browser/computer-use and API/MCP probing, then redirects suspicious activity into stateful traps instead of immediately blocking it.

## 2. Core Architecture & Components
- FastAPI server, middleware, health/readiness, and SOC API: `app/main.py`
- Detection scoring: browser telemetry, automation user agents, sensitive paths, prompt-injection patterns, and burst/fuzzing signals in `app/detection.py`
- SQLite/WAL tenant, API-key, event, session, and audit persistence: `app/db.py`, `app/store.py`
- Reverse proxy and upstream forwarding: `app/proxy.py`
- Sliding-window rate tracker: `app/ratelimit.py`
- Unwinnable game and API labyrinth: `app/traps/game_trap.py`, `app/traps/api_trap.py`
- Browser sensor: `sdk/aegis-sensor.js`; ASGI middleware: `sdk/python/aegis_middleware.py`
- Dashboard and traps: `static/index.html`, `static/trap_game.html`
- HMAC webhooks and JSON/CSV/CEF exports: `app/webhooks.py`, `app/exports.py`

```mermaid
flowchart LR
  Browser[Browser or Agent] --> Edge[FastAPI Edge]
  Sensor[aegis-sensor.js] --> Edge
  Edge --> Detect[Detection Engine]
  Detect -->|ALLOW| Origin[Upstream Origin]
  Detect -->|TRAP| Game[Vault-9 Game]
  Detect -->|TRAP| API[API Labyrinth]
  Detect --> Store[(SQLite WAL)]
  Store --> SOC[SOC Dashboard]
  Detect --> Webhook[HMAC Webhooks]
```

Dependencies include FastAPI, Uvicorn, Pydantic, httpx, and SQLite. Docker Compose is in `docker-compose.yml`.

## 3. Security Controls & Threat Model
The repo detects automation runtime hooks, WebDriver flags, robotic cadence, cursor signatures, DOM honeypot clicks, sensitive-path probes, injection keywords, privileged payloads, burst fuzzing, and automation user agents. Enforcement produces allow, block, game-trap, or API-trap verdicts in `app/detection.py`. Detection results are recorded as tenant-scoped events and immutable-style audit entries. Signed HMAC-SHA256 webhooks and CEF/CSV/JSON exports provide downstream detection outcomes. Prompt injection is addressed by regex signals only; no LLM guardrail or semantic classifier is implemented.

## 4. Working Demo / Run Steps
```bash
cp .env.example .env
docker compose up --build -d
```
The dashboard is served at `http://127.0.0.1:8000`. Tests cover human allow, browser-agent game trap, and API-tool labyrinth routing in `tests/test_detection.py`. Run `python -m pytest -v`.

## 5. Design Trade-offs, Gaps & Limitations
SQLite is the primary persistence layer and may not scale across replicas. Detection thresholds and trap delays are configurable, but scoring remains deterministic and local. The JS sensor and reverse proxy are prototype/security-research components; proxy fail behavior and tenant isolation are not equivalent to production-grade controls. Hardcoded or configurable demo values include score thresholds and delay ranges.

## 6. Enterprise Roadmap
Add distributed persistence and caching, authenticated tenant provisioning, cloud KMS, fleet/edge agents, signed sensor attestations, resilient webhook delivery, SIEM-native normalization, policy-as-code, RBAC, mTLS, audit retention, tamper-evident storage, and red-team evaluated ML detection.

## 7. Resume-Ready Bullets
- Designed a multi-tenant FastAPI detection platform that scores browser and API-agent behavior and routes suspicious activity into stateful deception traps.
- Implemented tenant-scoped SQLite persistence, Prometheus metrics, HMAC webhooks, CEF/CSV/JSON exports, and tested detection outcomes.
- Defined a hybrid threat model across automation fingerprints, behavioral telemetry, sensitive-path probes, prompt directives, and burst activity.
