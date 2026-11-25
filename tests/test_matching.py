from app.matching import _cpe_matches_asset
from app.models import Asset

def test_exact_version_match():
    asset = Asset(vendor="apache", product="http_server", version="2.4.50")
    cpe = {"vendor": "apache", "product": "http_server", "version": "2.4.50"}
    assert _cpe_matches_asset(cpe, asset) is True

def test_range_match():
    asset = Asset(vendor="apache", product="airflow", version="2.8.1")
    cpe = {
        "vendor": "apache", "product": "airflow", "version": "*",
        "v_start_incl": "2.8.0", "v_end_excl": "2.8.3",
    }
    assert _cpe_matches_asset(cpe, asset) is True

def test_range_excludes_upper_bound():
    asset = Asset(vendor="apache", product="airflow", version="2.8.3")
    cpe = {
        "vendor": "apache", "product": "airflow", "version": "*",
        "v_start_incl": "2.8.0", "v_end_excl": "2.8.3",
    }
    assert _cpe_matches_asset(cpe, asset) is False

def test_vendor_mismatch():
    asset = Asset(vendor="nginx", product="nginx", version="1.25.0")
    cpe = {"vendor": "apache", "product": "http_server", "version": "*"}
    assert _cpe_matches_asset(cpe, asset) is False