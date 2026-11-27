# Threatly - Threat Intelligence Platform

Threatly is a live Threat Intelligence Platform that ingests real-time CVE data from the NVD API 2.0, cross-references it with the CISA KEV catalog, matches it against user-defined infrastructure via CPE, scores risk deterministically, and generates actionable PDF reports.

## 🐳 Quick Demo (Docker)

```bash
docker compose up --build

> **Note on Docker:** The `Dockerfile` and `docker-compose.yml` are provided for one-command setup. Note that this was authored but not tested locally (Docker Desktop was not installed on the development machine). The manual setup steps below are fully tested and working.

## 🚀 Quick Start

### Prerequisites
- Python 3.10+
- PostgreSQL 14+ (running locally)
- NVD API Key (optional, but strongly recommended to avoid rate limiting)

### Setup

1. Clone the repository and enter the directory:
git clone https://github.com/khushi-goswami-03/threatly.git
cd threatly

2. Create and activate a virtual environment:
python -m venv .venv
# Windows: .\.venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate

3. Install dependencies:
pip install -r requirements.txt

4. Set up environment variables:
cp .env.example .env
Edit .env and set your DATABASE_URL and NVD_API_KEY.

5. Create the database tables:
python -c "from app.db import engine, Base; import app.models; Base.metadata.create_all(bind=engine)"

6. Run the initial seed sync (takes 2-20 mins depending on API key):
python -c "from app.ingestion.nvd import sync_nvd; sync_nvd(days_back=120)"
python -c "from app.ingestion.kev import sync_kev; sync_kev()"

7. Start the API and Dashboard:
uvicorn app.main:app --host 127.0.0.1 --port 8000
Open http://127.0.0.1:8000/ for the Dashboard and http://127.0.0.1:8000/docs for the API Swagger UI.

## 🏗️ Architecture & Data Flow

NVD API 2.0 ──(Delta Sync)──> Ingestion Service ──> PostgreSQL
CISA KEV JSON ─(KEV Flagging)──>        │                  │
                                        v                  v
                                Matching Engine ──> Scoring Engine
                                                           │
                                   ┌───────────────────────┴───────────────────────┐
                                   v                                               v
                            FastAPI Endpoints                            PDF Generator
                                   │                                               │
                                   v                                               v
                          HTML Dashboard                                 PDF Report

### Components
- Ingestion: Uses httpx to pull NVD deltas and KEV data. Implements exponential backoff, jitter, and rate-limit handling (429/503). Uses PostgreSQL ON CONFLICT DO UPDATE for idempotent upserts.
- Matching: Maps assets to CVEs using CPE strings. Handles exact version matches, wildcards (*), and version ranges (versionStartIncluding, versionEndExcluding).
- Scoring: Calculates a deterministic 0–100 risk score based on CVSS, KEV status, and asset exposure.
- API: FastAPI endpoints for CRUD operations, dashboard stats, and report generation.
- Frontend: A lightweight single-page HTML dashboard using Tailwind CSS (via CDN) to avoid Node.js build steps.

## ⚖️ Scoring Logic

The score is deterministic and designed to prioritize actively exploited vulnerabilities on internet-facing assets.

Base Score = (CVSS v3 Score / 10) * 100
Final Score = min(100, Base Score + KEV Boost + Exposure Boost)

- Base Score: Normalized to 0-100.
- KEV Boost: +20 points if the CVE is in the CISA Known Exploited Vulnerabilities catalog.
- Exposure Boost: +15 points if the matched asset has exposure = "internet-facing".

Risk Levels:
- 0-29: Low
- 30-59: Medium
- 60-79: High
- 80-100: Critical

Rationale: A CVSS 9.8 CVE (Base 98) that is actively exploited (+20) on an internet-facing asset (+15) reaches 100 (Critical). The cap ensures scores remain bounded, while the boosts ensure that a CVSS 7.0 (Base 70) KEV internet-facing vulnerability (Score 100) outranks a non-exploited CVSS 9.0 (Score 90).

## 📊 Data Model

- cves: Stores id, description, cvss_v3_score, cpe_list (JSONB), is_kev, references, modified_date.
- assets: User infrastructure. Stores id, name, vendor, product, version, exposure.
- findings: The junction of Asset + CVE. Stores asset_id, cve_id, score, risk_level, matched_cpe.
- sync_state: Tracks the last_nvd_sync timestamp to fetch only deltas on subsequent runs.

## 🔌 API Endpoints

- GET /api/health: Health check
- GET /api/cves: List CVEs (supports limit, q, severity)
- GET /api/assets: List assets
- POST /api/assets: Create a new asset
- GET /api/findings: List prioritized findings sorted by score
- GET /api/sync/stats: Dashboard stats (CVE count, KEV count, Asset count)
- GET /api/sync/status: Returns the last NVD sync timestamp
- GET /api/findings/report/pdf: Generates and downloads the PDF report
- POST /api/sync/full-sync: Triggers a full NVD + KEV sync in the background

## 🧪 Tests

Run the test suite (covers parsing, matching, and scoring):
pytest -q

## 🔒 Security Posture

- SQL Injection: Prevented by using SQLAlchemy ORM (parameterized queries).
- XSS: Prevented in the dashboard by using text interpolation, avoiding innerHTML injection of raw CVE data.
- Secrets: API keys and DB credentials are loaded via .env and not committed to version control.
- PDF Injection: CVEs are truncated to plain text; no HTML is rendered.
- Rate Limiting: Exponential backoff and Retry-After respect for NVD API 429/503 responses.

## ⚠️ Known Limitations

1. CPE Aliasing: The matching engine uses exact string matching for vendor and product. It does not automatically resolve aliases (e.g., apache vs httpd). Users must input canonical NVD CPE names.
2. Keyless Rate Limits: Without an NVD API key, the seed sync takes ~15 minutes due to the 5-requests-per-30-seconds limit.
3. Single-Threaded Scheduler: APScheduler runs inside the FastAPI process. In a multi-worker production deployment, this would trigger duplicate syncs and requires a distributed lock (e.g., Redis) or a dedicated Celery worker.
4. EPSS: The EPSS (Exploit Prediction Scoring System) multiplier is implemented in the scoring function but not enabled in the ingestion pipeline.

## 📸 Screenshots

**Dashboard Overview**
![Dashboard](https://raw.githubusercontent.com/khushi-goswami-03/threatly/main/Screenshots/dashboard.PNG)

**Asset Management (CRUD)**
![Assets](https://raw.githubusercontent.com/khushi-goswami-03/threatly/main/Screenshots/assets.PNG)

**Generated PDF Report**
![PDF Report](https://raw.githubusercontent.com/khushi-goswami-03/threatly/main/Screenshots/report.PNG)

**Findings Table**
![Findings](https://raw.githubusercontent.com/khushi-goswami-03/threatly/main/Screenshots/findings.PNG)