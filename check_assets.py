from app.db import SessionLocal
from app.models import CVE
from sqlalchemy import text

def count(vendor, product, version):
    db = SessionLocal()
    try:
        # JSONB containment operator: fast, indexed
        result = db.execute(
            text("SELECT COUNT(*) FROM cves WHERE cpe_list @> :q"),
            {"q": f'[{{"vendor": "{vendor}", "product": "{product}", "version": "{version}"}}]'}
        )
        return result.scalar()
    finally:
        db.close()

if __name__ == "__main__":
    print("apache:http_server:2.4.50 ->", count("apache", "http_server", "2.4.50"))
    print("nginx:nginx:1.18.0 ->", count("nginx", "nginx", "1.18.0"))
    print("oracle:mysql:5.7.0 ->", count("oracle", "mysql", "5.7.0"))
    print("microsoft:windows_server_2019:10.0 ->", count("microsoft", "windows_server_2019", "10.0"))