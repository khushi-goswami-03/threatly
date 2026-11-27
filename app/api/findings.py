from fastapi import APIRouter, Response
from app.db import SessionLocal
from app.models import Finding, CVE, Asset
from app.report import generate_pdf

router = APIRouter(prefix="/findings", tags=["findings"])

@router.get("")
def list_findings(asset_id: str | None = None, risk_level: str | None = None, limit: int = 200):
    db = SessionLocal()
    try:
        query = db.query(Finding)
        if asset_id:
            query = query.filter(Finding.asset_id == asset_id)
        if risk_level:
            query = query.filter(Finding.risk_level == risk_level)
        rows = query.order_by(Finding.score.desc()).limit(limit).all()
        out = []
        for f in rows:
            cve = db.get(CVE, f.cve_id)
            asset = db.get(Asset, f.asset_id)
            out.append({
                "id": f.id,
                "asset_id": f.asset_id,
                "asset_name": asset.name if asset else None,
                "cve_id": f.cve_id,
                "description": cve.description if cve else None,
                "score": f.score,
                "risk_level": f.risk_level,
                "is_kev": cve.is_kev if cve else False,
                "published_date": cve.published_date if cve else None,
                "references": cve.references if cve else [],
                "matched_cpe": f.matched_cpe,
                "first_seen": f.first_seen,
            })
        return out
    finally:
        db.close()

@router.get("/report/pdf")
def download_report():
    pdf_bytes = generate_pdf()
    return Response(
        content=pdf_bytes, 
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=tip_report.pdf"}
    )