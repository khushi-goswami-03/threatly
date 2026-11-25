from fastapi import APIRouter, BackgroundTasks
from app.db import SessionLocal
from app.models import SyncState, CVE, Finding, Asset
from app.ingestion.nvd import sync_nvd
from app.ingestion.kev import sync_kev
from app.matching import run_matching

router = APIRouter(prefix="/sync", tags=["sync"])

def _run_full_sync():
    sync_nvd()
    sync_kev()
    run_matching()

@router.post("/run")
def trigger_sync(background_tasks: BackgroundTasks):
    background_tasks.add_task(run_matching)
    return {"status": "matching queued"}

@router.post("/full-sync")
def trigger_full_sync(background_tasks: BackgroundTasks):
    background_tasks.add_task(_run_full_sync)
    return {"status": "full NVD + KEV sync started in background"}

@router.get("/status")
def sync_status():
    db = SessionLocal()
    try:
        state = db.get(SyncState, "nvd_last_modified")
        return {"last_nvd_sync": state.value if state else None}
    finally:
        db.close()

@router.get("/stats")
def get_stats():
    db = SessionLocal()
    try:
        return {
            "total_cves": db.query(CVE).count(),
            "total_kev": db.query(CVE).filter(CVE.is_kev == True).count(),
            "total_assets": db.query(Asset).count(),
        }
    finally:
        db.close()