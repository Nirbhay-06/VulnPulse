# 🛡️ VulnPulse

### Risk-Based SBOM & Software Supply Chain Vulnerability Prioritization

VulnPulse is a free, open-source security platform that analyzes Software Bills of Materials (SBOMs), identifies known vulnerabilities, and prioritizes security findings based on risk.

Instead of overwhelming users with hundreds of vulnerability alerts, VulnPulse organizes findings into four actionable priority levels (P1–P4), using intelligence from OSV.dev, CISA Known Exploited Vulnerabilities (KEV), and FIRST EPSS.

## ✨ Key Features

- **SBOM Analysis:** Analyze CycloneDX and SPDX SBOM files.
- **Multiple Input Formats:** Support for package-lock.json, requirements.txt, and go.mod.
- **Risk-Based Prioritization:** Automatically categorize vulnerabilities into P1, P2, P3, and P4.
- **Threat Intelligence:** Enrich vulnerability data using OSV.dev, CISA KEV, and FIRST EPSS.
- **Vulnerability Triage:** Review findings and manage their remediation workflow.
- **Risk Policy Simulator:** Experiment with prioritization thresholds without modifying existing findings.
- **Scan Comparison:** Identify new, persistent, and resolved vulnerabilities between scans.
- **Report Generation:** Export findings in CSV, JSON, and SARIF 2.1.0 formats.
- **Role-Based Access Control:** Separate administrator and analyst permissions.
- **Offline Resilience:** Retain cached threat intelligence when external feeds are unavailable.

## 🧰 Technology Stack

| Component | Technology |
|---|---|
| Frontend | React, TypeScript, Vite |
| Styling | Tailwind CSS |
| Backend | Python, FastAPI |
| Database | SQLite / PostgreSQL |
| ORM | SQLAlchemy |
| Migrations | Alembic |
| Authentication | JWT, Argon2id |
| Vulnerability Intelligence | OSV.dev, CISA KEV, FIRST EPSS |
| Deployment | Docker Compose |

## 📋 Prerequisites

Before installing VulnPulse, ensure you have:

- Git
- Docker Engine or Docker Desktop
- Docker Compose (Compose V2)
- An internet connection for retrieving live vulnerability intelligence

Optional scanning tools:

- Syft
- Trivy
- OSV-Scanner

These tools are optional. VulnPulse includes built-in Python parsers for supported file formats.

## 🚀 Installation and Setup

The recommended installation method is Docker Compose.

### Step 1: Clone the repository

Open your terminal and execute:

```bash
git clone https://github.com/Nirbhay-06/VulnPulse.git
```

Navigate into the project directory:

```bash
cd VulnPulse
```

### Step 2: Configure environment variables

Create your local environment configuration:

```bash
cp .env.example .env
```

Generate a secure application secret:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```

Copy the generated value into the `SECRET_KEY` field in your `.env` file.

Keep `.env` private. Never commit application secrets, passwords, or private configuration values to GitHub.

### Step 3: Build and start VulnPulse

Run:

```bash
docker compose up --build -d
```

Docker will:

1. Build the backend container.
2. Build the frontend container.
3. Start the backend service.
4. Wait for the backend health check.
5. Start the frontend service.

### Step 4: Verify the installation

Check the running containers:

```bash
docker compose ps
```

Check application logs:

```bash
docker compose logs -f
```

Once the containers are running, access the following services:

| Service | URL |
|---|---|
| VulnPulse Web Interface | http://localhost:8080 |
| Backend API | http://localhost:8000 |
| API Documentation | http://localhost:8000/docs |
| Health Check | http://localhost:8000/health |

## 🔐 Initial Account Setup

On the first launch, VulnPulse automatically redirects you to the initial setup page.

Follow these steps:

1. Open http://localhost:8080.
2. Navigate to the initial setup page.
3. Enter your full name.
4. Enter your email address.
5. Create a strong password.
6. Submit the registration form.
7. Sign in to your administrator account if prompted.

**Important:** Initial administrator registration is a one-time operation. Once an account has been created, the initial setup endpoint is permanently locked.

## 📖 Step-by-Step Usage Guide

### Step 1: Open the Dashboard

After signing in, you will enter the VulnPulse dashboard.

The dashboard provides an overview of your vulnerability analysis activities and security findings.

### Step 2: Synchronize Threat Intelligence

Navigate to:

`Threat Feeds → Sync CISA KEV Now`

Synchronize the threat intelligence feed before scanning.

VulnPulse uses:

- **OSV.dev:** Identifies known vulnerabilities affecting software components.
- **CISA KEV:** Identifies vulnerabilities known to be actively exploited.
- **FIRST EPSS:** Provides estimates of the probability of vulnerability exploitation.

Feed synchronization is optional for an initial scan. Previously cached intelligence can remain available when external services are unreachable.

### Step 3: Create a Project

Navigate to:

`Projects → New Project`

Create a project to organize your vulnerability scans.

Example:

| Field | Example |
|---|---|
| Project Name | sample-app |
| Description | Sample application security assessment |

Save the project.

### Step 4: Create a New Scan

Navigate to:

`New Scan`

Choose the appropriate scanning input.

Supported input formats include:

| Input | Format |
|---|---|
| CycloneDX SBOM | JSON |
| SPDX SBOM | JSON |
| Node.js dependencies | package-lock.json |
| Python dependencies | requirements.txt |
| Go dependencies | go.mod |

For your first scan, select:

`Upload File`

Upload the sample SBOM included in the repository:

```text
sample-sboms/sample.cdx.json
```

The default upload limit is 15 MB.

### Step 5: Monitor Scan Progress

After submitting the scan, VulnPulse processes the uploaded components and checks them against available vulnerability intelligence.

Monitor the scan status until it reaches:

- `completed`
- `completed_with_warnings`

A scan may complete with warnings when external vulnerability feeds are unavailable.

### Step 6: Inspect Prioritized Findings

After completing the scan, select:

`Inspect Prioritized Findings`

Review the vulnerability findings and their associated risk information.

VulnPulse categorizes findings into four priority levels:

| Priority | Classification | Meaning |
|---|---|---|
| P1 | Critical | Highest-priority findings, including actively exploited or exceptionally high-risk vulnerabilities |
| P2 | High | Vulnerabilities with elevated exploitation probability or high severity |
| P3 | Medium | Vulnerabilities requiring attention and planned remediation |
| P4 | Low | Lower-risk findings suitable for backlog management |

Each finding includes a human-readable priority explanation.

Prioritization considers available KEV, EPSS, CVSS, and severity information according to the active risk policy.

### Step 7: Perform Vulnerability Triage

Open the prioritized findings interface.

Review individual findings and use the available triage workflow to manage their remediation.

Focus on:

1. Identifying P1 vulnerabilities.
2. Reviewing P2 vulnerabilities.
3. Investigating affected software components.
4. Recording triage decisions.
5. Tracking remediation progress.

Triage activities are recorded in the application's audit history.

### Step 8: Simulate Risk Policies

Navigate to:

`Risk Policies`

Use the Risk Policy Simulator to experiment with prioritization thresholds.

You can evaluate how changes to risk thresholds affect the distribution of P1–P4 findings.

The simulator does not modify existing vulnerability findings or permanently change the database.

### Step 9: Compare Scan Results

Run another scan against the same project after updating its dependencies or remediation status.

Use the scan comparison functionality to identify:

- **New:** Vulnerabilities appearing in the latest scan.
- **Persisting:** Vulnerabilities present in both scans.
- **Resolved:** Vulnerabilities no longer detected in the latest scan.

This helps track vulnerability remediation over time.

### Step 10: Export Reports

Navigate to:

`Reports`

Choose the required report format:

| Format | Purpose |
|---|---|
| CSV | Spreadsheet analysis |
| JSON | Structured data and automation |
| SARIF 2.1.0 | Integration with security analysis workflows |

Download the report for further analysis, documentation, or integration with other security tools.

## 🧪 Sample SBOM

A sample CycloneDX SBOM is available in:

```text
sample-sboms/sample.cdx.json
```

Use this file to test the application without creating your own SBOM.

## 🖥️ Local Development

If you want to contribute to VulnPulse or modify its source code, you can run the frontend and backend separately.

### Backend Setup

```bash
cd backend

python3 -m venv .venv

source .venv/bin/activate

pip install -r requirements.txt

alembic upgrade head

uvicorn app.main:app --reload --port 8000
```

### Frontend Setup

Open another terminal:

```bash
cd frontend

npm install

npm run dev
```

Open:

```text
http://localhost:5173
```

The development frontend proxies API requests to the local backend.

## 🧫 Running Tests

### Backend

```bash
cd backend

ruff check app tests

pytest -v
```

### Frontend

```bash
cd frontend

npx tsc --noEmit

npm run build

npm test -- --run
```

## 🛠️ Troubleshooting

### 1. Docker cannot start

Check Docker status:

```bash
docker info
```

Ensure Docker Engine is running.

### 2. Missing SECRET_KEY error

Ensure that:

- `.env` exists in the project root.
- `SECRET_KEY` has a generated value.
- The value is not left as the example placeholder.

### 3. Frontend is not accessible

Check running containers:

```bash
docker compose ps
```

Inspect frontend logs:

```bash
docker compose logs frontend
```

### 4. Backend is unhealthy

Inspect backend logs:

```bash
docker compose logs backend
```

Check the health endpoint:

```text
http://localhost:8000/health
```

### 5. Vulnerability feeds are unavailable

Check your internet connection and retry synchronization.

Previously cached KEV and EPSS information is retained when external feeds are unreachable. OSV lookup failures may result in partial scans or warnings.

### 6. Optional scanner is unavailable

Syft, Trivy, and OSV-Scanner are optional.

If a selected scanning operation requires a missing CLI tool, install that tool or use a supported file-upload input instead.

### 7. Port already in use

Ensure ports 8080 and 8000 are available before starting Docker Compose.

## ⏹️ Stopping VulnPulse

To stop the running containers:

```bash
docker compose down
```

To start the application again:

```bash
docker compose up -d
```

Application data is stored in the local `data` directory through the Docker volume mapping.

Stopping containers does not require deleting this directory.

## 🔒 Security Considerations

VulnPulse incorporates several security controls:

- Argon2id password hashing.
- JWT-based authentication.
- Server-side role-based access control.
- Restricted file uploads.
- Path traversal protection.
- Rate limiting.
- Safe invocation of optional CLI tools.
- Audit logging.

**Deployment recommendations:**

- Never expose `.env` or application secrets publicly.
- Use strong administrator passwords.
- Use HTTPS when deploying beyond localhost.
- Restrict access to the application and database.
- Keep dependencies updated.
- Review scan results before making remediation decisions.

## 🏗️ Architecture

For more information about the internal architecture, database design, security controls, and vulnerability prioritization logic, see:

`docs/architecture.md`

## 🤝 Contributing

Contributions are welcome!

1. Fork the repository.
2. Create a feature branch.
3. Implement your changes.
4. Run the relevant tests.
5. Commit your changes.
6. Open a Pull Request.

## 📜 License

VulnPulse is released under the MIT License.

See [LICENSE](LICENSE) for details.

## 👨‍💻 Author

**Nirbhay-06**

GitHub: https://github.com/Nirbhay-06

---

<p align="center">
  Built for better vulnerability visibility and smarter security prioritization.
</p>
