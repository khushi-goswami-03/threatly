from app.config import settings


def compute_score(cvss: float | None, is_kev: bool, exposure: str) -> tuple[float, str]:
    """
    Deterministic score per documented formula:
      base_norm = round((cvss / 10) * 100)
      + kev_boost if is_kev
      + internet_facing_boost if exposure == 'internet-facing'
      capped at 100.
    """
    if cvss is None:
        base_norm = 0
    else:
        base_norm = round((cvss / 10) * 100)

    score = base_norm
    if is_kev:
        score += settings.kev_boost
    if exposure == "internet-facing":
        score += settings.internet_facing_boost
    score = min(score, 100)

    if score >= 80:
        level = "Critical"
    elif score >= 60:
        level = "High"
    elif score >= 30:
        level = "Medium"
    else:
        level = "Low"

    return score, level