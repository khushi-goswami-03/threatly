from app.scoring import compute_score

def test_cvss_only():
    assert compute_score(7.5, False, "internal") == (75, "High")

def test_kev_boost():
    assert compute_score(5.0, True, "internal") == (70, "High")

def test_internet_boost():
    assert compute_score(5.0, False, "internet-facing") == (65, "High")

def test_both_boosts_capped():
    score, level = compute_score(9.0, True, "internet-facing")
    assert score == 100
    assert level == "Critical"

def test_no_cvss():
    assert compute_score(None, True, "internet-facing") == (35, "Medium")