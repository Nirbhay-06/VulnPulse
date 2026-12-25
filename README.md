# VulnPulse

[![CI Status](https://github.com/Nirbhay-06/VulnPulse/actions/workflows/ci.yml/badge.svg)](https://github.com/Nirbhay-06/VulnPulse/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-cyan.svg)](LICENSE)

**VulnPulse** is a free, open-source, risk-based **SBOM and supply-chain vulnerability prioritizer** designed to eliminate alert fatigue. It ingests SBOMs, lockfiles, local repository paths, or Docker image targets, matches real vulnerabilities via **OSV.dev**, enriches them with **CISA KEV** and **FIRST EPSS**, deterministically buckets findings into **P1–P4** priority tiers with human-readable explanations, tracks triage workflows with full audit logging, and exports **CSV, JSON, and SARIF v2.1.0** reports.

---

## Key Capabilities

- **Zero-credential first-run setup:** Automatically redirects empty databases to a one-time `/setup` flow to create the initial `admin` account, then locks `/setup` permanently (`403`).
- **Role-Based Access Control (RBAC):** Server-side enforcement for `admin` and `analyst` roles using Argon2id password hashing and signed JWT sessions (HttpOnly cookie + Bearer token).
- **Pure-Python ingestion (always available):** CycloneDX JSON, SPDX JSON, `package-lock.json` (v1/v2/v3), `requirements.txt`, and `go.mod` with a 15 MB upload limit and strict `SCAN_ALLOWED_ROOT` path-traversal protection.
- **Optional CLI wrappers:** Auto-detected via `shutil.which()` at startup (`syft`, `trivy`, `osv-scanner`) and invoked safely with `subprocess.run([...], shell=False)`.
- **Offline resilience:** Retains cached CISA KEV and FIRST EPSS records when external feeds are unreachable.
- **Deterministic P1–P4 prioritization & simulator:** Human-readable `priority_reason` strings plus a non-mutating **Risk Policy Simulator**.
- **Exports & Scan Delta:** Formula-safe CSV, structured JSON, and GitHub-compatible SARIF v2.1.0, plus scan-to-scan comparison (*new*, *persisting*, *resolved*).

---

## Quick Start (Docker Compose)

1. **Clone the repository and configure `.env`:**
   ```bash
   git clone https://github.com/Nirbhay-06/VulnPulse.git
   cd VulnPulse
   cp .env.example .env
   ```
   Generate a strong `SECRET_KEY` and set it in `.env`:
   ```bash
   python3 -c "import secrets; print(secrets.token_urlsafe(48))"
   ```

2. **Build and launch:**
   ```bash
   docker compose up --build -d
   ```

3. **Verify health & open VulnPulse:**
   - Web UI: `http://localhost:8080`
   - Backend API docs: `http://localhost:8000/docs`
   - Health check: `http://localhost:8000/health`

On first launch, you will be redirected to `/setup` to create your administrator account.

---

## Local Development

### Backend (FastAPI + SQLAlchemy 2.0 + Alembic)
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

### Frontend (React 18 + TypeScript + Vite + Tailwind)
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` (API requests proxy automatically to `http://127.0.0.1:8000`).

---

## Running Automated Tests

```bash
# Backend: lint, migration check, pytest
cd backend
ruff check app tests
pytest -v

# Frontend: type-check, build, Vitest
cd frontend
npx tsc --noEmit
npm run build
npm test -- --run
```

---

## Walkthrough: Scanning a Sample SBOM

1. Complete `/setup` and sign in as your administrator.
2. Go to **Threat Feeds** and click **Sync CISA KEV Now** (optional if running offline).
3. Go to **Projects** → **New Project** and create `sample-app`.
4. Go to **New Scan**, choose **Upload File**, and upload [`sample-sboms/sample.cdx.json`](sample-sboms/sample.cdx.json).
5. Watch live scan status poll until `completed` (or `completed_with_warnings` if offline).
6. Click **Inspect Prioritized Findings** to triage findings in the slide-over drawer, simulate threshold adjustments under **Risk Policies**, and download **CSV / JSON / SARIF v2.1.0** reports under **Reports**.

---

## Architecture & Security

See [`docs/architecture.md`](docs/architecture.md) for the complete architecture, offline fallback behavior, database schema, and security controls matrix.

## License

Released under the [MIT License](LICENSE).
