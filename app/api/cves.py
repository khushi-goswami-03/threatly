from fastapi import APIRouter, Query
from app.db import SessionLocal
from app.models import CVE

router = APIRouter(prefix="/cves", tags=["cves"])

@router.get("")
def list_cves(
    severity: str | None = None,
    vendor: str | None = None,
    product: str | None = None,
    q: str | None = None,
    limit: int = Query(50, le=500),
):
    db = SessionLocal()
    try:
        query = db.query(CVE)
        if severity:
            query = query.filter(CVE.severity == severity.upper())
        if vendor:
            query = query.filter(CVE.cpe_list.contains([{"vendor": vendor.lower()}]))
        if product:
            query = query.filter(CVE.cpe_list.contains([{"product": product.lower()}]))
        if q:
            query = query.filter(CVE.description.ilike(f"%{q}%"))
        rows = query.order_by(CVE.modified_date.desc()).limit(limit).all()
        return [
            {
                "id": r.id, "description": r.description,
                "cvss_v3_score": r.cvss_v3_score, "severity": r.severity,
                "is_kev": r.is_kev, "modified_date": r.modified_date,
                "references": r.references,
            }
            for r in rows
        ]
    finally:
        db.close()

@router.get("/{cve_id}")
def get_cve(cve_id: str):
    db = SessionLocal()
    try:
        r = db.get(CVE, cve_id)
        if not r:
            from fastapi import HTTPException
            raise HTTPException(404, "cve not found")
        return {
            "id": r.id, "description": r.description,
            "cvss_v3_score": r.cvss_v3_score, "cvss_v3_vector": r.cvss_v3_vector,
            "severity": r.severity, "is_kev": r.is_kev,
            "cpe_list": r.cpe_list, "references": r.references,
            "published_date": r.published_date, "modified_date": r.modified_date,
        }
    finally:
        db.close()
