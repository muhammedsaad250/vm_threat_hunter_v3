"""
reporting/report_generator.py
Professional report generation in PDF, HTML, and JSON formats.

PDF: Requires reportlab (pip install reportlab)
HTML: Pure Python, no extra dependencies
JSON: Built-in
"""
from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

from hunting.models import Report, ThreatVerdict

log = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# HTML Report
# ─────────────────────────────────────────────────────────────────────────────

_SEV_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH":     "#ef4444",
    "MEDIUM":   "#f59e0b",
    "LOW":      "#22c55e",
    "INFO":     "#94a3b8",
}

_VERDICT_COLORS = {
    "BENIGN":          "#22c55e",
    "SUSPICIOUS":      "#f59e0b",
    "MALICIOUS":       "#ef4444",
    "CRITICAL_THREAT": "#dc2626",
}


def generate_html(report: Report) -> str:
    """Generate a self-contained HTML report."""
    summary   = report.summary()
    verdict   = report.verdict.value if isinstance(report.verdict, ThreatVerdict) else str(report.verdict)
    sev_color = _SEV_COLORS.get("CRITICAL" if verdict == "CRITICAL_THREAT" else ("HIGH" if verdict == "MALICIOUS" else verdict), "#94a3b8")
    vc        = _VERDICT_COLORS.get(verdict, "#94a3b8")
    top_iocs  = report.top_iocs(15)
    mitre     = report.all_mitre_techniques()

    def _esc(s: str) -> str:
        return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")

    # Build findings HTML
    findings_html = ""
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        group = report.findings_by_severity(sev)
        if not group:
            continue
        color = _SEV_COLORS[sev]
        findings_html += f'<div class="sev-section"><h3 style="color:{color}">{sev} ({len(group)})</h3>'
        for f in group:
            techs = ", ".join(f"{t.technique_id}" for t in f.mitre_techniques)
            ev_lines = "".join(f"<li>{_esc(ev[:120])}</li>" for ev in f.evidence[:5])
            rem_lines = "".join(f"<li>{_esc(r)}</li>" for r in f.remediation[:3])
            findings_html += f"""
<div class="finding" style="border-left:3px solid {color}">
  <div class="finding-title">{_esc(f.check_name)}</div>
  <div class="finding-desc">{_esc(f.description)}</div>
  {"<div class='mitre-tags'>" + "".join(f'<span class="tag">{_esc(t)}</span>' for t in techs.split(", ") if t) + "</div>" if techs else ""}
  {"<ul class='evidence'>" + ev_lines + "</ul>" if ev_lines else ""}
  {"<div class='remediation'><b>Remediation:</b><ul>" + rem_lines + "</ul></div>" if rem_lines else ""}
</div>"""
        findings_html += "</div>"

    # IOC table
    ioc_rows = ""
    for ioc in top_iocs:
        rep_color = {"malicious": "#ef4444", "suspicious": "#f59e0b", "clean": "#22c55e"}.get(ioc.reputation or "", "#94a3b8")
        ioc_rows += f"""<tr>
  <td>{_esc(ioc.ioc_type if isinstance(ioc.ioc_type, str) else ioc.ioc_type.value)}</td>
  <td><code>{_esc(ioc.value)}</code></td>
  <td style="color:{rep_color};font-weight:bold">{_esc(ioc.reputation or "unknown")}</td>
  <td>{_esc(ioc.detection_ratio or "")}</td>
  <td>{_esc(ioc.threat_category or "")}</td>
</tr>"""

    # MITRE table
    mitre_rows = ""
    for t in mitre[:20]:
        mitre_rows += f"""<tr>
  <td><a href="{_esc(t.url or '')}" target="_blank">{_esc(t.technique_id)}</a></td>
  <td>{_esc(t.technique_name)}</td>
  <td><span class="tag">{_esc(t.tactic)}</span></td>
</tr>"""

    # AI summary
    ai_block = ""
    if report.ai_summary:
        ai_block = f"""
<div class="card">
  <h2>🤖 AI Executive Summary</h2>
  <p>{_esc(report.ai_summary)}</p>
  {"<h3>Recommended Actions</h3><ol>" + "".join(f"<li>{_esc(a)}</li>" for a in report.ai_remediation[:10]) + "</ol>" if report.ai_remediation else ""}
</div>"""

    os_block = ""
    if report.os_profile:
        p = report.os_profile
        os_block = f"""
<div class="card">
  <h2>🖥 Host Profile</h2>
  <table><tr><th>OS</th><td>{_esc(p.os_type)} {_esc(p.os_version)}</td></tr>
  <tr><th>Hostname</th><td>{_esc(p.hostname)}</td></tr>
  <tr><th>Domain</th><td>{_esc(p.domain or 'N/A')}</td></tr>
  <tr><th>Security Products</th><td>{_esc(", ".join(p.security_products) or 'None detected')}</td></tr>
  </table>
</div>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Threat Hunt Report — {_esc(report.vm_name)}</title>
<style>
  :root {{
    --bg: #0a0f1a; --card: #111827; --card2: #1e2530;
    --text: #e2e8f0; --muted: #94a3b8; --accent: #3b82f6;
    --border: #2d3748; --font: 'Courier New', monospace;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: var(--font); font-size: 13px; line-height: 1.6; }}
  .container {{ max-width: 1200px; margin: 0 auto; padding: 24px; }}
  .header {{ background: #0f172a; border: 1px solid var(--border); border-radius: 8px; padding: 24px; margin-bottom: 20px; }}
  .header h1 {{ font-size: 20px; color: var(--accent); }}
  .header .meta {{ color: var(--muted); font-size: 11px; margin-top: 8px; }}
  .verdict-badge {{ display: inline-block; padding: 6px 16px; border-radius: 4px; font-size: 14px; font-weight: bold;
    color: white; background: {vc}; margin-top: 12px; }}
  .score-bar {{ margin-top: 12px; }}
  .score-bar-bg {{ background: var(--card2); height: 12px; border-radius: 6px; overflow: hidden; width: 300px; display: inline-block; }}
  .score-bar-fill {{ background: {vc}; height: 100%; width: {report.risk_score}%; transition: width 1s; }}
  .score-label {{ color: var(--muted); font-size: 11px; margin-left: 8px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .stat-card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 16px; text-align: center; }}
  .stat-card .num {{ font-size: 28px; font-weight: bold; }}
  .stat-card .lbl {{ font-size: 10px; color: var(--muted); text-transform: uppercase; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 20px; margin-bottom: 20px; }}
  .card h2 {{ font-size: 14px; color: var(--accent); margin-bottom: 16px; border-bottom: 1px solid var(--border); padding-bottom: 8px; }}
  .card h3 {{ font-size: 12px; color: var(--muted); margin: 12px 0 8px 0; }}
  .finding {{ background: var(--card2); border-radius: 6px; padding: 14px; margin-bottom: 10px; }}
  .finding-title {{ font-weight: bold; font-size: 13px; margin-bottom: 4px; }}
  .finding-desc {{ color: var(--muted); font-size: 11px; margin-bottom: 8px; }}
  .mitre-tags {{ margin-bottom: 8px; }}
  .tag {{ display: inline-block; background: #1e3a5f; color: #93c5fd; padding: 2px 8px; border-radius: 12px; font-size: 10px; margin: 2px; }}
  .evidence {{ font-size: 10px; color: #475569; margin: 6px 0 6px 14px; max-height: 100px; overflow: hidden; }}
  .remediation {{ font-size: 10px; color: #6ee7b7; margin-top: 6px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 11px; }}
  th {{ background: var(--card2); color: var(--muted); padding: 8px 12px; text-align: left; font-weight: normal; }}
  td {{ padding: 8px 12px; border-bottom: 1px solid var(--border); }}
  code {{ font-family: var(--font); color: #93c5fd; }}
  a {{ color: var(--accent); }}
  .sev-section {{ margin-bottom: 16px; }}
  .timeline-item {{ display: flex; gap: 12px; padding: 6px 0; border-bottom: 1px solid var(--border); }}
  .timeline-ts {{ color: var(--muted); font-size: 10px; min-width: 160px; }}
  .timeline-ev {{ font-size: 11px; }}
  @media print {{ body {{ background: white; color: black; }} .card {{ border: 1px solid #ddd; }} }}
</style>
</head>
<body>
<div class="container">

  <div class="header">
    <h1>⚑ VM THREAT HUNT REPORT</h1>
    <div class="meta">
      VM: <b>{_esc(report.vm_name)}</b> &nbsp;|&nbsp;
      Host: <b>{_esc(report.host)}</b> &nbsp;|&nbsp;
      Timestamp: {_esc(report.timestamp)} &nbsp;|&nbsp;
      Status: {_esc(report.status.upper())} &nbsp;|&nbsp;
      Duration: {report.scan_duration_s}s
    </div>
    <div><span class="verdict-badge">{verdict}</span></div>
    <div class="score-bar">
      <div class="score-bar-bg"><div class="score-bar-fill"></div></div>
      <span class="score-label">RISK SCORE: {report.risk_score}/100</span>
    </div>
  </div>

  <div class="grid">
    <div class="stat-card"><div class="num" style="color:#dc2626">{summary['CRITICAL']}</div><div class="lbl">Critical</div></div>
    <div class="stat-card"><div class="num" style="color:#ef4444">{summary['HIGH']}</div><div class="lbl">High</div></div>
    <div class="stat-card"><div class="num" style="color:#f59e0b">{summary['MEDIUM']}</div><div class="lbl">Medium</div></div>
    <div class="stat-card"><div class="num" style="color:#22c55e">{summary['LOW']}</div><div class="lbl">Low</div></div>
    <div class="stat-card"><div class="num" style="color:#3b82f6">{len(report.iocs)}</div><div class="lbl">IOCs</div></div>
    <div class="stat-card"><div class="num" style="color:#a78bfa">{len(mitre)}</div><div class="lbl">MITRE Techs</div></div>
  </div>

  {os_block}
  {ai_block}

  <div class="card">
    <h2>🔍 Findings</h2>
    {findings_html if findings_html else '<p style="color:var(--muted)">No findings detected.</p>'}
  </div>

  {"<div class='card'><h2>🎯 Indicators of Compromise</h2><table><thead><tr><th>Type</th><th>Value</th><th>Reputation</th><th>Detection Ratio</th><th>Category</th></tr></thead><tbody>" + ioc_rows + "</tbody></table></div>" if ioc_rows else ""}

  {"<div class='card'><h2>🗺 MITRE ATT&CK Coverage</h2><table><thead><tr><th>Technique</th><th>Name</th><th>Tactic</th></tr></thead><tbody>" + mitre_rows + "</tbody></table></div>" if mitre_rows else ""}

  {"<div class='card'><h2>📋 Incident Timeline</h2>" + "".join(f'<div class="timeline-item"><div class="timeline-ts">{_esc(t.timestamp)}</div><div class="timeline-ev">{_esc(t.event)}</div></div>' for t in report.timeline[-30:]) + "</div>" if report.timeline else ""}

  {"<div class='card'><h2>⚠ Errors / Notes</h2><ul>" + "".join(f"<li>{_esc(e)}</li>" for e in report.errors) + "</ul></div>" if report.errors else ""}

  <div style="color:var(--muted);font-size:10px;text-align:center;padding:20px 0">
    Generated by VM Threat Hunting Platform v2 — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
  </div>

</div>
</body>
</html>"""
    return html


# ─────────────────────────────────────────────────────────────────────────────
# PDF Report (requires reportlab)
# ─────────────────────────────────────────────────────────────────────────────

def generate_pdf(report: Report, output_path: str) -> bool:
    """Generate PDF report. Returns True on success."""
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.units import mm
        from reportlab.lib.colors import HexColor, white, black
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak,
        )
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.enums import TA_LEFT, TA_CENTER
    except ImportError:
        log.warning("reportlab not installed — PDF export unavailable. pip install reportlab")
        return False

    summary = report.summary()
    verdict = report.verdict.value if isinstance(report.verdict, ThreatVerdict) else str(report.verdict)

    doc = SimpleDocTemplate(
        output_path, pagesize=A4,
        leftMargin=15*mm, rightMargin=15*mm,
        topMargin=15*mm, bottomMargin=15*mm,
    )

    styles = getSampleStyleSheet()
    title_style  = ParagraphStyle("TitleStyle",  parent=styles["Title"],  fontSize=18, textColor=HexColor("#3b82f6"))
    h2_style     = ParagraphStyle("H2Style",     parent=styles["Heading2"], fontSize=13, textColor=HexColor("#3b82f6"))
    body_style   = ParagraphStyle("BodyStyle",   parent=styles["Normal"], fontSize=9, leading=14)
    code_style   = ParagraphStyle("CodeStyle",   parent=styles["Code"],   fontSize=8, fontName="Courier")
    muted_style  = ParagraphStyle("MutedStyle",  parent=styles["Normal"], fontSize=8, textColor=HexColor("#94a3b8"))

    SEV_HEX = {"CRITICAL": "#dc2626", "HIGH": "#ef4444", "MEDIUM": "#f59e0b", "LOW": "#22c55e", "INFO": "#94a3b8"}

    story = []
    story.append(Paragraph("⚑  VM THREAT HUNT REPORT", title_style))
    story.append(Spacer(1, 5*mm))

    meta_data = [
        ["VM Name",   report.vm_name,     "Host",      report.host],
        ["Timestamp", report.timestamp,   "Status",    report.status.upper()],
        ["Risk Score", f"{report.risk_score}/100", "Verdict", verdict],
        ["Duration",  f"{report.scan_duration_s}s", "Total Findings", str(sum(summary.values()))],
    ]
    t = Table(meta_data, colWidths=[35*mm, 55*mm, 35*mm, 55*mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), HexColor("#111827")),
        ("TEXTCOLOR",  (0, 0), (-1, -1), HexColor("#e2e8f0")),
        ("FONTNAME",   (0, 0), (-1, -1), "Courier"),
        ("FONTSIZE",   (0, 0), (-1, -1), 8),
        ("GRID",       (0, 0), (-1, -1), 0.5, HexColor("#2d3748")),
        ("PADDING",    (0, 0), (-1, -1), 5),
    ]))
    story.append(t)
    story.append(Spacer(1, 8*mm))

    # OS Profile
    if report.os_profile:
        story.append(Paragraph("Host Profile", h2_style))
        p = report.os_profile
        story.append(Paragraph(
            f"OS: {p.os_type} {p.os_version} | Hostname: {p.hostname} | Domain: {p.domain or 'N/A'} | "
            f"Security Products: {', '.join(p.security_products) or 'None detected'}",
            body_style,
        ))
        story.append(Spacer(1, 5*mm))

    # AI Summary
    if report.ai_summary:
        story.append(Paragraph("AI Executive Summary", h2_style))
        story.append(Paragraph(report.ai_summary, body_style))
        story.append(Spacer(1, 5*mm))

    # Summary table
    story.append(Paragraph("Findings Summary", h2_style))
    sum_data = [["Severity", "Count"]] + [[sev, str(cnt)] for sev, cnt in summary.items() if cnt > 0]
    st = Table(sum_data, colWidths=[60*mm, 30*mm])
    st.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), HexColor("#0f172a")),
        ("TEXTCOLOR",  (0, 0), (-1, 0), HexColor("#3b82f6")),
        ("FONTNAME",   (0, 0), (-1, -1), "Courier"),
        ("FONTSIZE",   (0, 0), (-1, -1), 9),
        ("GRID",       (0, 0), (-1, -1), 0.5, HexColor("#2d3748")),
        ("PADDING",    (0, 0), (-1, -1), 5),
        ("BACKGROUND", (0, 1), (-1, -1), HexColor("#111827")),
        ("TEXTCOLOR",  (0, 1), (-1, -1), HexColor("#e2e8f0")),
    ]))
    story.append(st)
    story.append(Spacer(1, 8*mm))

    # Findings
    story.append(Paragraph("Detailed Findings", h2_style))
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        group = report.findings_by_severity(sev)
        if not group:
            continue
        col = HexColor(SEV_HEX[sev])
        story.append(Paragraph(f"── {sev} ({len(group)}) ──", ParagraphStyle(
            f"sev_{sev}", parent=styles["Normal"], textColor=col, fontSize=10, fontName="Courier-Bold",
        )))
        for f in group:
            story.append(Spacer(1, 2*mm))
            story.append(Paragraph(f"[{f.severity}] {f.check_name}", ParagraphStyle(
                "FindTitle", parent=styles["Normal"], fontName="Courier-Bold", fontSize=9, textColor=col,
            )))
            story.append(Paragraph(f.description, body_style))
            if f.mitre_techniques:
                techs = ", ".join(f"{t.technique_id} ({t.tactic})" for t in f.mitre_techniques)
                story.append(Paragraph(f"MITRE: {techs}", muted_style))
            if f.evidence:
                for ev in f.evidence[:3]:
                    story.append(Paragraph(f"  › {ev[:120]}", code_style))
            if f.remediation:
                story.append(Paragraph("Remediation:", muted_style))
                for r in f.remediation[:3]:
                    story.append(Paragraph(f"  • {r}", muted_style))
        story.append(Spacer(1, 4*mm))

    # MITRE
    mitre = report.all_mitre_techniques()
    if mitre:
        story.append(PageBreak())
        story.append(Paragraph("MITRE ATT&CK Coverage", h2_style))
        mitre_data = [["Technique ID", "Name", "Tactic"]] + [
            [t.technique_id, t.technique_name, t.tactic] for t in mitre[:30]
        ]
        mt = Table(mitre_data, colWidths=[35*mm, 65*mm, 45*mm])
        mt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), HexColor("#0f172a")),
            ("TEXTCOLOR",  (0, 0), (-1, 0), HexColor("#3b82f6")),
            ("BACKGROUND", (0, 1), (-1, -1), HexColor("#111827")),
            ("TEXTCOLOR",  (0, 1), (-1, -1), HexColor("#e2e8f0")),
            ("FONTNAME",   (0, 0), (-1, -1), "Courier"),
            ("FONTSIZE",   (0, 0), (-1, -1), 8),
            ("GRID",       (0, 0), (-1, -1), 0.5, HexColor("#2d3748")),
            ("PADDING",    (0, 0), (-1, -1), 4),
        ]))
        story.append(mt)

    # IOCs
    top_iocs = report.top_iocs(20)
    if top_iocs:
        story.append(PageBreak())
        story.append(Paragraph("Top Indicators of Compromise", h2_style))
        ioc_data = [["Type", "Value", "Reputation", "Detection Ratio", "Category"]] + [
            [
                ioc.ioc_type.value if hasattr(ioc.ioc_type, "value") else str(ioc.ioc_type),
                ioc.value[:50],
                ioc.reputation or "unknown",
                ioc.detection_ratio or "",
                (ioc.threat_category or "")[:20],
            ]
            for ioc in top_iocs
        ]
        it = Table(ioc_data, colWidths=[25*mm, 55*mm, 25*mm, 30*mm, 30*mm])
        it.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), HexColor("#0f172a")),
            ("TEXTCOLOR",  (0, 0), (-1, 0), HexColor("#3b82f6")),
            ("BACKGROUND", (0, 1), (-1, -1), HexColor("#111827")),
            ("TEXTCOLOR",  (0, 1), (-1, -1), HexColor("#e2e8f0")),
            ("FONTNAME",   (0, 0), (-1, -1), "Courier"),
            ("FONTSIZE",   (0, 0), (-1, -1), 7),
            ("GRID",       (0, 0), (-1, -1), 0.5, HexColor("#2d3748")),
            ("PADDING",    (0, 0), (-1, -1), 3),
        ]))
        story.append(it)

    # AI Remediation
    if report.ai_remediation:
        story.append(PageBreak())
        story.append(Paragraph("Recommended Actions", h2_style))
        for i, action in enumerate(report.ai_remediation[:15], 1):
            story.append(Paragraph(f"{i}. {action}", body_style))
            story.append(Spacer(1, 2*mm))

    doc.build(story)
    log.info("PDF report saved to %s", output_path)
    return True


# ─────────────────────────────────────────────────────────────────────────────
# Public interface
# ─────────────────────────────────────────────────────────────────────────────

def save_all_formats(report: Report, reports_dir: Path) -> dict:
    """Save report in JSON, TXT, HTML (and PDF if reportlab available). Returns paths dict."""
    reports_dir.mkdir(exist_ok=True)
    ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = reports_dir / f"report_{report.vm_name}_{ts}"
    paths = {}

    # JSON
    json_path = str(base) + ".json"
    Path(json_path).write_text(report.to_json(), encoding="utf-8")
    paths["json"] = json_path

    # TXT
    txt_path = str(base) + ".txt"
    Path(txt_path).write_text(report.to_text(), encoding="utf-8")
    paths["txt"] = txt_path

    # HTML
    html_path = str(base) + ".html"
    Path(html_path).write_text(generate_html(report), encoding="utf-8")
    paths["html"] = html_path

    # PDF (optional)
    pdf_path = str(base) + ".pdf"
    if generate_pdf(report, pdf_path):
        paths["pdf"] = pdf_path
    else:
        log.info("PDF skipped (reportlab not installed)")

    return paths
