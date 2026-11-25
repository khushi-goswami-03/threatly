from fastapi import APIRouter, HTTPException
from app.db import SessionLocal
from app.models import Asset
from app.schemas import AssetIn, AssetOut
from sqlalchemy.exc import IntegrityError

router = APIRouter(prefix="/assets", tags=["assets"])

@router.get("", response_model=list[AssetOut])
def list_assets():
    db = SessionLocal()
    try:
        return db.query(Asset).all()
    finally:
        db.close()

@router.post("", response_model=AssetOut, status_code=201)
def create_asset(payload: AssetIn):
    db = SessionLocal()
    try:
        a = Asset(**payload.model_dump())
        db.add(a)
        db.commit()
        db.refresh(a)
        return a
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "asset id already exists")
    finally:
        db.close()

@router.put("/{asset_id}", response_model=AssetOut)
def update_asset(asset_id: str, payload: AssetIn):
    db = SessionLocal()
    try:
        a = db.get(Asset, asset_id)
        if not a:
            raise HTTPException(404, "asset not found")
        for k, v in payload.model_dump().items():
            setattr(a, k, v)
        db.commit()
        db.refresh(a)
        return a
    finally:
        db.close()

@router.delete("/{asset_id}", status_code=204)
def delete_asset(asset_id: str):
    db = SessionLocal()
    try:
        a = db.get(Asset, asset_id)
        if not a:
            raise HTTPException(404, "asset not found")
        db.delete(a)
        db.commit()
    finally:
        db.close()
