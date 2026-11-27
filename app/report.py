from fpdf import FPDF
from fpdf.fonts import FontFace
from datetime import datetime
from collections import defaultdict
import re

from app.db import SessionLocal
from app.models import Finding, Asset, CVE


class PDFReport(FPDF):
    def header(self):
        self.set_font("Helvetica", "B", 14)
        self.cell(0, 10, "Threat Intelligence Platform - Vulnerability Report", border=False, align="C")
        self.ln(8)
        self.set_font("Helvetica", "I", 9)
        self.cell(0, 5, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", border=False, align="C")
        self.ln(12)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.cell(0, 10, f"Page {self.page_no()}", align="C")


def summarize_description(text: str) -> str:
    if not text:
        return "No description available."

    text = text.replace("\n", " ").replace("\r", " ")
    text = re.sub(r'\s+', ' ', text).strip()

    sentences = re.split(r'(?<=[.!?])\s+', text)

    boilerplate_keywords = [
        "this issue affects", "users are recommended", "we recommend",
        "upgrade to", "fixed in", "advisory", "is available",
        "has been addressed", "please update", "released"
    ]

    clean_sentences = []
    for s in sentences:
        if any(kw in s.lower() for kw in boilerplate_keywords):
            continue
        clean_sentences.append(s)
        if len(clean_sentences) >= 2:
            break

    summary = " ".join(clean_sentences)
    if not summary:
        summary = sentences[0] if sentences else text
    return summary


def generate_pdf() -> bytes:
    pdf = PDFReport()
    pdf.add_page()

    db = SessionLocal()
    try:
        findings = db.query(Finding, Asset, CVE)\
                     .join(Asset, Finding.asset_id == Asset.id)\
                     .join(CVE, Finding.cve_id == CVE.id)\
                     .order_by(Finding.score.desc()).all()
    finally:
        db.close()

    # 1. Executive Summary
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 10, "1. Executive Summary", ln=True)

    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, f"Total Findings: {len(findings)}", ln=True)

    crit = sum(1 for f, a, c in findings if f.risk_level == "Critical")
    high = sum(1 for f, a, c in findings if f.risk_level == "High")

    db2 = SessionLocal()
    try:
        total_kev_db = db2.query(CVE).filter(CVE.is_kev == True).count()
    finally:
        db2.close()

    pdf.cell(0, 6, f"Critical Risk: {crit} | High Risk: {high} | Total KEV in DB: {total_kev_db}", ln=True)
    pdf.ln(10)

    # 2. Findings grouped by asset
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 10, "2. Findings by Asset", ln=True)
    pdf.ln(2)

    by_asset = defaultdict(list)
    for f, a, c in findings:
        by_asset[(a.id, a.name, a.exposure)].append((f, a, c))

    headings_style = FontFace(emphasis="BOLD", fill_color=(220, 220, 220))
    col_widths = (15, 25, 25, 12, 113)

    for (asset_id, asset_name, exposure), rows in by_asset.items():
        # Page break before group if close to bottom
        if pdf.get_y() > 240:
            pdf.add_page()

        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(0, 0, 0)
        pdf.cell(
            0, 6,
            f"Asset: {asset_name} ({asset_id})  |  Exposure: {exposure}  |  Findings: {len(rows)}",
            ln=True,
        )
        pdf.ln(2)

        table_data = []
        for f, a, c in rows:
            desc = summarize_description(c.description)
            table_data.append((
                str(f.score),
                c.id,
                a.name,
                "YES" if c.is_kev else "-",
                desc,
            ))

        pdf.set_font("Helvetica", "", 8)
        with pdf.table(
            col_widths=col_widths,
            text_align=("CENTER", "LEFT", "LEFT", "CENTER", "LEFT"),
            headings_style=headings_style,
            line_height=5,
            padding=2,
        ) as table:
            header_row = table.row()
            for title in ("Score", "CVE ID", "Asset", "KEV", "Description"):
                header_row.cell(title)
            for row_data in table_data:
                row = table.row()
                for cell in row_data:
                    row.cell(cell)

        pdf.ln(6)

    # 3. Remediation References
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 10, "3. Remediation References", ln=True)
    pdf.set_font("Helvetica", "", 9)

    seen_cves = set()
    for f, a, c in findings:
        if c.id not in seen_cves and c.references:
            seen_cves.add(c.id)

            if pdf.get_y() > 260:
                pdf.add_page()

            pdf.set_font("Helvetica", "B", 9)
            pdf.cell(0, 6, f"{c.id}:", ln=True)
            pdf.set_font("Helvetica", "U", 8)
            pdf.set_text_color(0, 0, 255)
            for ref in c.references[:2]:
                pdf.cell(0, 5, ref, link=ref, ln=True)
            pdf.set_text_color(0, 0, 0)
            pdf.ln(2)

    return bytes(pdf.output())