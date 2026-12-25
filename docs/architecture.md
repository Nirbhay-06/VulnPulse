# VulnPulse — Requirements, Architecture & Edge-Case Design

## 1. Overview & Operating Principles
VulnPulse is a free, open-source, risk-based SBOM and supply-chain vulnerability prioritizer designed to eliminate alert fatigue by turning raw vulnerability lists into deterministic **P1–P4** queues enriched with **CISA KEV** and **FIRST EPSS** intelligence.

Core design principles:
- **Production-grade, zero mock data:** Every UI view queries real REST endpoints backed by SQLAlchemy 2.0 (SQLite in WAL mode by default; PostgreSQL-compatible via `DATABASE_URL`).
- **Offline-first resilience:** Cached KEV/EPSS rows in the local database remain queryable whenever external threat feeds are unreachable.
- **Zero-trust security defaults:** No hardcoded credentials, Argon2id password hashing, JWT verification on every protected route, server-side RBAC, `shell=False` for optional CLI tools, strict `SCAN_ALLOWED_ROOT` path containment, 15 MB upload cap, and rate limiting.
- **Graceful degradation:** Pure-Python parsers always operate even when optional CLIs (`syft`, `trivy`, `osv-scanner`) are absent.

---

## 2. First-Run Empty Database Flow
1. On every request to `/api/v1/auth/status`, the backend checks `SELECT COUNT(*) FROM users`.
2. When `user_count == 0`:
   - `needs_setup` is `true`.
   - Frontend auth guard redirects all routes to `/setup`.
   - `POST /api/v1/setup` is unlocked and accepts `{ email, full_name, password }` (strong password validation enforced), creates the initial `admin` user with Argon2id hash, creates the default active `RiskPolicy` row if none exists, writes an `audit_logs` entry (`setup.complete`), issues a signed JWT (HttpOnly cookie + token payload), and returns `201 Created`.
   - To eliminate race conditions on concurrent `/setup` requests, creation runs inside a transaction that verifies `user_count == 0` under lock/check and catches uniqueness violations with `403 Forbidden`.
3. Once `user_count > 0`:
   - `POST /api/v1/setup` permanently returns `403 Forbidden` with detail `"Initial setup has already been completed."`.
   - Unauthenticated frontend routes redirect to `/login`.
   - Authenticated routes enforce role-based access (`admin` vs `analyst`).

---

## 3. Offline Resilience & External Feed Fallback
| External Source | Endpoint | Normal Behavior | Unreachable / Failure Fallback |
| --- | --- | --- | --- |
| **CISA KEV** | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Async `httpx` fetch (timeout + bounded retry/backoff), upsert into `kev_entries`, record `success` in `feed_sync_logs`. | Retain existing `kev_entries` intact; log `failed` (with sanitized error message) in `feed_sync_logs`; never wipe cached rows; matching continues against cached KEV. |
| **FIRST EPSS** | `https://api.first.org/data/v1/epss` | Batched CVE lookups (chunks of 100 CVEs), cache scores into `vulnerabilities.epss_score` and log sync status in `feed_sync_logs`. | Retain existing cached `epss_score` values; findings still bucket deterministically using CVSS/severity + cached KEV; reason notes when EPSS is unavailable (`EPSS N/A`). |
| **OSV.dev** | `https://api.osv.dev/v1/querybatch` & `/v1/query` | Batched component queries (chunked) with retries/backoff on 429/5xx, fetching full advisory details for matched IDs. | Scan completes with `status=completed_with_warnings` or `partial` / clear `error_message` depending on whether zero vs. some batches succeeded, preserves parsed components in DB, and records diagnostic details without crashing the server. |

Also note: when a scan is uploaded or triggered, components are always persisted first so the SBOM Explorer stays complete even in offline environments.

---

## 4. Missing-CLI Scanner Graceful Degradation
At application startup (and surfaced via `GET /api/v1/system/status`):
- Probe `shutil.which("syft")`, `shutil.which("trivy")`, and `shutil.which("osv-scanner")`.
- Record `{ name, available, path, version? }` without raising errors when absent.
- Pure-Python parsers are **always available**:
  1. **CycloneDX JSON** (`bomFormat == "CycloneDX"`)
  2. **SPDX JSON** (`spdxVersion` starting with `SPDX-`)
  3. **`package-lock.json`** (lockfile v1, v2, v3)
  4. **`requirements.txt`** (pins, extras, markers, comments, `-r` safely ignored, invalid lines skipped/reported)
  5. **`go.mod`** (`require` single & block directives, `replace` handled cleanly, indirect comments stripped)
- When a user selects a Docker target or CLI scanner that is not installed, the API returns a clear `422 Unprocessable Entity` / `400 Bad Request` (or scan job message) naming the missing CLI tool and remediation steps, while keeping pure-Python file uploads and local-path scans fully operational.
- Any invocation of an available CLI uses `subprocess.run([...], shell=False, capture_output=True, text=True, timeout=...)` with strict input validation (rejecting flags injected via image names/paths starting with `-`).

---

## 5. Deterministic Risk Prioritization (P1–P4)
Evaluated strictly against the active `RiskPolicy` row:
- Defaults: `kev_auto_p1=True`, `p1_epss_threshold=0.70`, `p2_epss_threshold=0.30`, `p1_cvss_threshold=9.0`, `p2_cvss_threshold=7.0`.
- Decision order (first match wins):
  1. **P1 (Critical / Active Exploit):**
     - `is_kev` and `kev_auto_p1` -> `"P1: Listed in CISA KEV (EPSS {epss:.2f})"` (or `"EPSS N/A"`)
     - `epss_score >= p1_epss_threshold` -> `"P1: High exploit probability (EPSS {epss:.2f} >= {thr:.2f})"`
     - `cvss_score >= p1_cvss_threshold` -> `"P1: Critical CVSS score ({cvss:.1f} >= {thr:.1f})"`
  2. **P2 (High Risk):**
     - `epss_score >= p2_epss_threshold` -> `"P2: Elevated exploit probability (EPSS {epss:.2f} >= {thr:.2f})"`
     - `cvss_score >= p2_cvss_threshold` -> `"P2: High CVSS score ({cvss:.1f} >= {thr:.1f})"`
     - Severity is `CRITICAL` or `HIGH` (when CVSS missing) -> `"P2: High/Critical advisory severity ({severity})"`
  3. **P3 (Medium):**
     - `cvss_score >= 4.0` or severity is `MODERATE`/`MEDIUM` -> `"P3: Moderate risk (CVSS {cvss:.1f})"` / `"P3: Moderate advisory severity"`
  4. **P4 (Low / Backlog):**
     - All remaining findings -> `"P4: Low risk / backlog (CVSS {cvss:.1f}, EPSS {epss:.2f})"`

The **Risk Policy Simulator** (`POST /api/v1/policies/simulate`) runs the exact same pure prioritizer function in memory over existing findings and returns `{ before_counts, after_counts, transitions, sample_changes }` without mutating any DB row.

---

## 6. Security Controls Matrix
- **Passwords:** Argon2id (`argon2-cffi`), min length 10 with complexity check.
- **Sessions:** Signed HS256 JWT (`PyJWT`) using `SECRET_KEY` (generated at runtime only if explicitly allowed in dev, required in prod via `.env`), delivered in `HttpOnly`, `SameSite=Lax` cookie **and** accepted via `Authorization: Bearer <token>` for API clients.
- **RBAC:** `require_roles("admin")` / `get_current_user` enforced server-side on every endpoint.
  - `admin`: full access including `/users`, `/policies` write, `/feeds/sync`, `/audit-logs`, `/system`.
  - `analyst`: projects, scans, findings triage, components, exports, read-only feeds & policies, self profile/password change.
- **Path Traversal Guard:** `Path(scan_root).resolve()` checked via `target.is_relative_to(allowed_root)` before reading any local path. Symlink escapes resolved before check.
- **Upload Limit:** Stream-checked 15 MB cap (`MAX_UPLOAD_BYTES = 15 * 1024 * 1024`) with extension & JSON structure validation; returns `413 Payload Too Large` or `400 Bad Request`.
- **Rate Limiting:** `slowapi` limits on `/setup`, `/auth/login`, `/scans` trigger endpoints.
- **Audit Logging:** Every mutating sensitive action (setup, login, password change, user CRUD, project CRUD, scan trigger, triage update/bulk, policy update, feed sync, export) writes to `audit_logs`.
- **Structured Logging:** JSON logs with timestamps, level, logger, request ID, and message—never logging secrets, tokens, or password hashes.

---

## 7. Database Schema & Indexes
10 SQLAlchemy 2.0 tables with Alembic initial migration:
- `users`, `projects`, `scans`, `components`, `vulnerabilities`, `findings`, `kev_entries`, `feed_sync_logs`, `risk_policies`, `audit_logs`

Required indexes:
- `(scan_id, ecosystem, name)` on `components`
- `(project_id, priority_tier, triage_status)` on `findings`
- `cve_id` on `vulnerabilities`
- `created_at` on `scans`, `findings`, and `audit_logs`

SQLite WAL mode enabled via SQLAlchemy `connect` event listener (`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;`) whenever `DATABASE_URL` uses SQLite.

---

## 8. Exports & Scan Delta
- **CSV:** Formula-injection safe CSV (`=`, `+`, `-`, `@` prefixed cleanly when needed? Wait: keep data readable and sanitize leading dangerous Excel formula characters if string starts with `=`, `+`, `-`, `@`, `\t`, `\r`).
- **JSON:** Structured report containing metadata, summary metrics, and full finding details.
- **SARIF v2.1.0:** Valid schema pointing to `https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json`, mapping `P1`/`P2` -> `error`, `P3` -> `warning`, `P4` -> `note`, with `rules`, `results`, `locations`, and `properties`.
- **Scan Delta:** Compares two scans `(base_scan_id, target_scan_id)` in the same project keyed by `(ecosystem, component_name, vulnerability_id/osv_id)` to return `new`, `persisting`, and `resolved` findings.

---

## 9. Deployment & CI Architecture
- Monorepo: `backend/` (FastAPI + SQLAlchemy + Alembic + pytest) and `frontend/` (React 18 + TypeScript + Vite + Tailwind + TanStack Query + Recharts + Vitest).
- GitHub Actions CI (`.github/workflows/ci.yml`): backend `pytest`, frontend `tsc --noEmit` + `npm run build` + `npm test`, and Docker build check.
- Docker Compose: `backend` (non-root Python 3.11-slim running Alembic migrations on startup, `./data` volume) + `frontend` (multi-stage build served via nginx proxying `/api` and `/health` to backend).
