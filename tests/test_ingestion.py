from app.ingestion.nvd import _parse_cves

SAMPLE = {
    "vulnerabilities": [{
        "cve": {
            "id": "CVE-2024-99999",
            "descriptions": [{"lang": "en", "value": "Test vuln"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {
                "baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/...", "baseSeverity": "CRITICAL"
            }}]},
            "configurations": [{"nodes": [{"cpeMatch": [{
                "vulnerable": True,
                "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
                "versionStartIncluding": "1.0.0",
                "versionEndExcluding": "1.2.0",
            }]}]}],
            "published": "2024-01-01T00:00:00.000",
            "lastModified": "2024-06-01T00:00:00.000",
            "references": [{"url": "https://example.com/advisory"}],
        }
    }]
}

def test_parse_extracts_fields():
    rows = _parse_cves(SAMPLE)
    assert len(rows) == 1
    r = rows[0]
    assert r["id"] == "CVE-2024-99999"
    assert r["cvss_v3_score"] == 9.8
    assert r["cpe_list"][0]["vendor"] == "acme"
    assert r["cpe_list"][0]["v_end_excl"] == "1.2.0"