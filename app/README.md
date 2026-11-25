# Threat Intelligence Platform (TIP)

A live Threat Intelligence Platform prototype that ingests real CVE data from the NVD, cross-references it with the CISA KEV catalog, matches it against user-defined infrastructure, scores the risk, and generates PDF vulnerability reports.

## 1. Quick Start

### Prerequisites
- Python 3.10+
- PostgreSQL 14+ (running locally or via Docker)
- An NVD API Key (optional, but strongly recommended to avoid rate limiting). Get one [here](https://nvd.nist.gov/developers/request-an-api-key).

### Setup
```bash
# 1. Clone the repository and enter the directory
cd tip

# 2. Create and activate a virtual environment
python -m venv .venv
# Windows: .\.venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Set up environment variables
cp .env.example .env
# Edit .env and add your DATABASE_URL and NVD_API_KEY

# 5. Create the database tables
python -c "from app.db import engine, Base; import app.models; Base.metadata.create_all(bind=engine)"

# 6. Run the initial seed sync (takes 2-20 mins depending on API key)
python -c "from app.ingestion.nvd import sync_nvd; sync_nvd(days_back=120)"
python -c "from app.ingestion.kev import sync_kev; sync_kev()"

# 7. Start the API and Dashboard
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload