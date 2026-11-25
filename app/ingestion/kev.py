import httpx
from sqlalchemy import update
from app.config import settings
from app.db import SessionLocal
from app.models import CVE

def sync_kev() -> int:
    """Fetch CISA KEV catalog and flag matching CVEs. Returns flagged count."""
    with httpx.Client(timeout=30) as client:
        r = client.get(settings.kev_url)
        r.raise_for_status()
        data = r.json()

    kev_ids = {v["cveID"] for v in data.get("vulnerabilities", [])}

    db = SessionLocal()
    try:
        flagged = 0
        # Batch update to avoid parameter limits
        kev_list = list(kev_ids)
        for i in range(0, len(kev_list), 1000):
            chunk = kev_list[i:i + 1000]
            result = db.execute(
                update(CVE)
                .where(CVE.id.in_(chunk))
                .where(CVE.is_kev.is_(False))
                .values(is_kev=True)
            )
            flagged += result.rowcount
        db.commit()
        return flagged
    finally:
        db.close()