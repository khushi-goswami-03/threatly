from app.scoring import compute_score
from packaging.version import Version, InvalidVersion
from app.db import SessionLocal
from app.models import CVE, Asset, Finding
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy import func
import uuid


def _norm(s: str | None) -> str:
    return (s or "").lower().replace(" ", "_").replace("-", "_")


def _version_in_range(asset_ver: str, cpe: dict) -> bool:
    cpe_ver = cpe["version"]
    has_bounds = any(cpe.get(k) for k in
                     ("v_start_incl", "v_end_excl", "v_start_excl", "v_end_incl"))

    # Exact version string in CPE (not wildcard) must equal asset version
    if cpe_ver not in ("*", "-"):
        if cpe_ver == asset_ver:
            return True
        if not has_bounds:
            return False
        # else fall through to range check

    # Wildcard with no bounds = "all versions"
    if cpe_ver in ("*", "-") and not has_bounds:
        return True

    try:
        v = Version(asset_ver)
        if cpe.get("v_start_incl") and v < Version(cpe["v_start_incl"]):
            return False
        if cpe.get("v_start_excl") and v <= Version(cpe["v_start_excl"]):
            return False
        if cpe.get("v_end_incl") and v > Version(cpe["v_end_incl"]):
            return False
        if cpe.get("v_end_excl") and v >= Version(cpe["v_end_excl"]):
            return False
        return True
    except (InvalidVersion, TypeError):
        return cpe["version"] == asset_ver


def _cpe_matches_asset(cpe: dict, asset: Asset) -> bool:
    if _norm(cpe["vendor"]) != _norm(asset.vendor):
        return False
    if _norm(cpe["product"]) != _norm(asset.product):
        return False
    return _version_in_range(asset.version, cpe)


def run_matching() -> int:
    db = SessionLocal()
    try:
        assets = db.query(Asset).all()
        cves = db.query(CVE).all()

        findings = []
        for asset in assets:
            for cve in cves:
                for cpe in (cve.cpe_list or []):
                    if _cpe_matches_asset(cpe, asset):
                        score, risk = compute_score(cve.cvss_v3_score, cve.is_kev, asset.exposure)
                        findings.append({
                            "id": str(uuid.uuid4()),
                            "asset_id": asset.id,
                            "cve_id": cve.id,
                            "matched_cpe": f"{cpe['vendor']}:{cpe['product']}:{cpe['version']}",
                            "score": score,
                            "risk_level": risk,
                        })
                        break

        if findings:
            stmt = insert(Finding).values(findings)
            stmt = stmt.on_conflict_do_update(
                constraint="uq_asset_cve",
                set_={
                    "matched_cpe": stmt.excluded.matched_cpe,
                    "score": stmt.excluded.score,
                    "risk_level": stmt.excluded.risk_level,
                    "last_seen": func.now(),
                },
            )
            db.execute(stmt)
            db.commit()
        return len(findings)
    finally:
        db.close()
