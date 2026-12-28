from __future__ import annotations

import html
import json
from io import BytesIO
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .config import REPORTS
from .database import db


MODE_RU = {"basic": "Базовый", "advanced": "Расширенный", "deep": "Глубокий"}
SEV_RU = {
    "Critical": "Критический",
    "High": "Высокий",
    "Medium": "Средний",
    "Low": "Низкий",
    "Informational": "Инфо",
}


async def build_html_report(scan_id: int) -> Path:
    scan = await db.get_scan(scan_id)
    findings = await db.get_findings(scan_id)
    if not scan:
        raise ValueError("scan not found")
    summary = {}
    try:
        summary = json.loads(scan.get("summary_json") or "{}")
    except json.JSONDecodeError:
        pass

    rows = []
    for f in findings:
        rows.append(f"""
        <article class="finding sev-{html.escape(f['severity'])}">
          <header>
            <span class="badge">{html.escape(SEV_RU.get(f['severity'], f['severity']))}</span>
            <span class="status">{html.escape(f.get('status') or '')}</span>
            <h3>{html.escape(f['title'])}</h3>
          </header>
          <p>{html.escape(f.get('description') or '')}</p>
          <dl>
            <dt>URL</dt><dd>{html.escape(f.get('url') or '')}</dd>
            <dt>Инструмент</dt><dd>{html.escape(f.get('tool') or '')}</dd>
            <dt>Доказательство</dt><dd><pre>{html.escape((f.get('evidence') or '')[:2000])}</pre></dd>
            <dt>Влияние</dt><dd>{html.escape(f.get('impact') or '')}</dd>
            <dt>Как исправить</dt><dd>{html.escape(f.get('remediation') or '')}</dd>
          </dl>
        </article>
        """)

    by = summary.get("by_severity") or {}
    doc = f"""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Отчёт #{scan_id} — BLACKBOX SCANNER</title>
<style>
body{{margin:0;font-family:-apple-system,system-ui,sans-serif;background:#0b0d10;color:#e8eef5;}}
.wrap{{max-width:860px;margin:0 auto;padding:20px;}}
h1{{font-size:1.4rem;margin:0 0 8px;}}
.meta{{color:#9aa7b5;font-size:.9rem;margin-bottom:20px;}}
.stats span{{display:inline-block;margin:4px 8px 4px 0;padding:6px 10px;border-radius:8px;background:#151a21;}}
.finding{{background:#12161c;border:1px solid #222a35;border-radius:12px;padding:14px;margin:12px 0;}}
.badge{{background:#0f766e;color:#fff;padding:2px 8px;border-radius:999px;font-size:.75rem;margin-right:6px;}}
.sev-Critical .badge{{background:#b91c1c;}}
.sev-High .badge{{background:#c2410c;}}
.sev-Medium .badge{{background:#a16207;}}
.sev-Low .badge{{background:#334155;}}
pre{{white-space:pre-wrap;word-break:break-word;background:#0b0d10;padding:8px;border-radius:8px;font-size:.8rem;}}
dt{{color:#9aa7b5;margin-top:8px;font-size:.8rem;}}
dd{{margin:2px 0 0;}}
</style></head><body><div class="wrap">
<h1>Отчёт сканирования #{scan_id}</h1>
<div class="meta">
Цель: {html.escape(scan['target_url'])}<br/>
Режим: {html.escape(MODE_RU.get(scan['mode'], scan['mode']))}<br/>
Статус: {html.escape(scan['status'])}<br/>
Начало: {html.escape(scan.get('started_at') or '')}<br/>
Конец: {html.escape(scan.get('finished_at') or '')}<br/>
Длительность: {summary.get('duration_seconds', '—')} с
</div>
<div class="stats">
<span>Всего: {len(findings)}</span>
<span>Critical: {by.get('Critical',0)}</span>
<span>High: {by.get('High',0)}</span>
<span>Medium: {by.get('Medium',0)}</span>
<span>Low: {by.get('Low',0)}</span>
<span>Info: {by.get('Informational',0)}</span>
</div>
{''.join(rows) if rows else '<p>Находок нет.</p>'}
</div></body></html>"""
    path = REPORTS / f"report-{scan_id}.html"
    path.write_text(doc, encoding="utf-8")
    return path


async def build_pdf_report(scan_id: int) -> Path:
    scan = await db.get_scan(scan_id)
    findings = await db.get_findings(scan_id)
    if not scan:
        raise ValueError("scan not found")
    path = REPORTS / f"report-{scan_id}.pdf"
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm)
    styles = getSampleStyleSheet()
    title = ParagraphStyle("T", parent=styles["Heading1"], fontSize=16, textColor=colors.HexColor("#0f766e"))
    body = ParagraphStyle("B", parent=styles["BodyText"], fontSize=9, leading=12)
    story = [
        Paragraph(f"BLACKBOX SCANNER — отчёт #{scan_id}", title),
        Spacer(1, 6),
        Paragraph(f"Цель: {html.escape(scan['target_url'])}", body),
        Paragraph(f"Режим: {MODE_RU.get(scan['mode'], scan['mode'])}", body),
        Paragraph(f"Статус: {scan['status']}", body),
        Spacer(1, 10),
    ]
    data = [["Уровень", "Название", "Инструмент", "Статус"]]
    for f in findings[:200]:
        data.append([
            SEV_RU.get(f["severity"], f["severity"]),
            (f["title"] or "")[:80],
            f.get("tool") or "",
            f.get("status") or "",
        ])
    table = Table(data, colWidths=[70, 250, 70, 70])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#151a21")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f4f6")]),
    ]))
    story.append(table)
    doc.build(story)
    path.write_bytes(buf.getvalue())
    return path
