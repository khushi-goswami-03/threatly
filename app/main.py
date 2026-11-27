from contextlib import asynccontextmanager
from fastapi import FastAPI
from apscheduler.schedulers.background import BackgroundScheduler
from app.db import engine, Base
from app.ingestion.nvd import sync_nvd
from app.ingestion.kev import sync_kev
from app.matching import run_matching
from app.api import cves, assets, findings, sync
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from fastapi.responses import JSONResponse

scheduler = BackgroundScheduler()

def _scheduled_sync():
    print("Starting 2-hour scheduled sync...")
    nvd_count = sync_nvd()
    kev_count = sync_kev()
    finding_count = run_matching()
    print(f"Scheduled sync complete: nvd={nvd_count} kev={kev_count} findings={finding_count}")

@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    # Auto-sync every 2 hours
    scheduler.add_job(_scheduled_sync, "interval", hours=2, id="full_sync")
    scheduler.start()
    yield
    scheduler.shutdown()

app = FastAPI(title="TIP Prototype", lifespan=lifespan)
app.include_router(cves.router, prefix="/api")
app.include_router(assets.router, prefix="/api")
app.include_router(findings.router, prefix="/api")
app.include_router(sync.router, prefix="/api")
app.mount("/static", StaticFiles(directory="app/static"), name="static")
limiter = Limiter(key_func=get_remote_address, default_limits=["100/minute"])
app.state.limiter = limiter

@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(request, exc):
    return JSONResponse(status_code=429, content={"detail": "Too many requests"})

@app.get("/")
def dashboard():
    return FileResponse("app/static/dashboard.html")

@app.get("/api/health")
def health():
    return {"status": "ok"}