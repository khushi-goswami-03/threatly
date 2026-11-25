from sqlalchemy import (
    Column, String, Float, Boolean, DateTime, ForeignKey, Index,
    UniqueConstraint, Text
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql import func
from app.db import Base

class CVE(Base):
    __tablename__ = "cves"

    id = Column(String, primary_key=True)  # CVE-YYYY-NNNN
    description = Column(Text)
    cvss_v3_score = Column(Float)
    cvss_v3_vector = Column(String)
    severity = Column(String)
    cpe_list = Column(JSONB, default=list)      # normalized: [{vendor, product, version, v_start_incl, v_end_excl, v_start_excl, v_end_incl}]
    published_date = Column(DateTime)
    modified_date = Column(DateTime, index=True)
    references = Column(JSONB, default=list)
    is_kev = Column(Boolean, default=False, index=True)
    epss_score = Column(Float, nullable=True)
    raw_json = Column(JSONB)
    last_seen = Column(DateTime, server_default=func.now(), onupdate=func.now())


class Asset(Base):
    __tablename__ = "assets"

    id = Column(String, primary_key=True)
    name = Column(String, nullable=False)
    type = Column(String)
    vendor = Column(String, index=True)
    product = Column(String, index=True)
    version = Column(String)
    os = Column(String)
    exposure = Column(String)  # internet-facing | internal
    owner = Column(String)
    tags = Column(JSONB, default=list)
    created_at = Column(DateTime, server_default=func.now())
    updated_at = Column(DateTime, server_default=func.now(), onupdate=func.now())


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("asset_id", "cve_id", name="uq_asset_cve"),
        Index("ix_findings_asset_score", "asset_id", "score"),
    )

    id = Column(String, primary_key=True)
    asset_id = Column(String, ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    cve_id = Column(String, ForeignKey("cves.id"), index=True)
    matched_cpe = Column(String)
    score = Column(Float, index=True)
    risk_level = Column(String)
    first_seen = Column(DateTime, server_default=func.now())
    last_seen = Column(DateTime, server_default=func.now(), onupdate=func.now())
    remediation_status = Column(String, default="open")


class SyncState(Base):
    __tablename__ = "sync_state"

    key = Column(String, primary_key=True)  # e.g., "nvd_last_modified"
    value = Column(String)
    updated_at = Column(DateTime, server_default=func.now(), onupdate=func.now())