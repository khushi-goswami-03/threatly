import time
import httpx
from datetime import datetime, timedelta, timezone
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type
from app.config import settings
from app.db import SessionLocal
from app.models import CVE, SyncState
from sqlalchemy.dialects.postgresql import insert

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# NVD limits: 5 req/30s keyless, 50 req/30s keyed [citation:7][citation:12]
INTERVAL = 0.7 if settings.nvd_api_key else 6.5
MAX_RANGE_DAYS = 120  # NVD API hard limit [citation:6]


class RateLimited(Exception):
    pass


def _headers():
    return {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}


def _parse_cves(payload: dict) -> list[dict]:
    """Extract CVEs with flattened, normalized CPE match criteria."""
    out = []
    for vuln in payload.get("vulnerabilities", []):
        c = vuln["cve"]
        metrics = c.get("metrics", {}).get("cvssMetricV31", [])
        cvss = metrics[0]["cvssData"] if metrics else {}

        cpes = []
        for config in c.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if not match.get("vulnerable"):
                        continue
                    # cpe:2.3:a:vendor:product:version:...
                    parts = match["criteria"].split(":")
                    cpes.append({
                        "vendor": parts[3],
                        "product": parts[4],
                        "version": parts[5],
                        "v_start_incl": match.get("versionStartIncluding"),
                        "v_end_excl": match.get("versionEndExcluding"),
                        "v_start_excl": match.get("versionStartExcluding"),
                        "v_end_incl": match.get("versionEndIncluding"),
                    })

        out.append({
            "id": c["id"],
            "description": next(
                (d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), ""
            ),
            "cvss_v3_score": cvss.get("baseScore"),
            "cvss_v3_vector": cvss.get("vectorString"),
            "severity": cvss.get("baseSeverity"),
            "cpe_list": cpes,
            "published_date": c.get("published"),
            "modified_date": c.get("lastModified"),
            "references": [r["url"] for r in c.get("references", [])],
            "raw_json": c,
        })
    return out


@retry(
    retry=retry_if_exception_type(RateLimited),
    wait=wait_exponential(multiplier=2, min=4, max=60),
    stop=stop_after_attempt(4),
)
def _fetch_page(params: dict, start_index: int) -> dict:
    params = {**params, "startIndex": start_index, "resultsPerPage": 2000}
    with httpx.Client(timeout=30) as client:
        r = client.get(NVD_BASE, params=params, headers=_headers())
        if r.status_code in (403, 429, 503):
            retry_after = r.headers.get("Retry-After")
            wait = int(retry_after) if retry_after and retry_after.isdigit() else 30
            time.sleep(wait)
            raise RateLimited()
        r.raise_for_status()
        return r.json()


def sync_nvd(days_back: int | None = None) -> int:
    """Incremental sync using lastModStartDate. Returns upserted count."""
    db = SessionLocal()
    try:
        state = db.get(SyncState, "nvd_last_modified")
        if days_back:
            start = datetime.now(timezone.utc) - timedelta(days=days_back)
        elif state:
            start = datetime.fromisoformat(state.value)
        else:
            start = datetime.now(timezone.utc) - timedelta(days=MAX_RANGE_DAYS)

        end = datetime.now(timezone.utc)
        # Clamp to NVD's 120-day per-request ceiling
        if (end - start).days > MAX_RANGE_DAYS:
            start = end - timedelta(days=MAX_RANGE_DAYS)

        params = {
            "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "lastModEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
        }

        total_upserted = 0
        start_index = 0
        total_results = None

        while total_results is None or start_index < total_results:
            payload = _fetch_page(params, start_index)
            total_results = payload.get("totalResults", 0)
            rows = _parse_cves(payload)
            if rows:
                stmt = insert(CVE).values(rows)
                stmt = stmt.on_conflict_do_update(
                    index_elements=["id"],
                    set_={
                        "description": stmt.excluded.description,
                        "cvss_v3_score": stmt.excluded.cvss_v3_score,
                        "cvss_v3_vector": stmt.excluded.cvss_v3_vector,
                        "severity": stmt.excluded.severity,
                        "cpe_list": stmt.excluded.cpe_list,
                        "modified_date": stmt.excluded.modified_date,
                        "references": stmt.excluded.references,
                        "raw_json": stmt.excluded.raw_json,
                    },
                )
                db.execute(stmt)
                db.commit()
                total_upserted += len(rows)

            start_index += 2000
            time.sleep(INTERVAL)

        db.merge(SyncState(key="nvd_last_modified", value=end.isoformat()))
        db.commit()
        return total_upserted
    finally:
        db.close()