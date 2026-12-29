from __future__ import annotations

import html
import json
from io import BytesIO
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from .config import REPORTS
from .database import db
from .remediation import get_remediation
from .scoring import GRADE_COLORS, report_score


MODE_RU = {"basic": "Базовый", "advanced": "Расширенный", "deep": "Глубокий"}
SEV_RU = {
    "Critical": "Критический",
    "High": "Высокий",
    "Medium": "Средний",
    "Low": "Низкий",
    "Informational": "Инфо",
}
SEV_COLOR = {
    "Critical": colors.HexColor("#b91c1c"),
    "High": colors.HexColor("#c2410c"),
    "Medium": colors.HexColor("#a16207"),
    "Low": colors.HexColor("#475569"),
    "Informational": colors.HexColor("#0f766e"),
}

_FONT = "DejaVu"
_FONT_B = "DejaVu-Bold"
_registered = False


def _ensure_fonts() -> None:
    global _registered
    if _registered:
        return
    base = Path("/usr/share/fonts/truetype/dejavu")
    pdfmetrics.registerFont(TTFont(_FONT, str(base / "DejaVuSans.ttf")))
    pdfmetrics.registerFont(TTFont(_FONT_B, str(base / "DejaVuSans-Bold.ttf")))
    _registered = True


def _html_score(scan: dict, findings: list[dict]) -> str:
    sc = report_score(scan, findings)
    if not sc:
        return '<header class="score-head"><span>Оценка безопасности: нет — скан не завершён</span></header>'
    color = GRADE_COLORS.get(sc["grade"], "#9aa7b5")
    return (
        f'<header class="score-head" style="border-color:{color}">'
        f'<div class="score-grade" style="color:{color};border-color:{color}">{html.escape(sc["grade"])}</div>'
        f'<div><div class="score-label">Оценка безопасности</div>'
        f'<div class="score-value">{int(sc["score"])}<span> / 100</span></div></div></header>'
    )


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
        guide = get_remediation(f)
        links = " · ".join(
            f'<a href="{html.escape(l["url"], quote=True)}" target="_blank" rel="noopener noreferrer">{html.escape(l["label"])}</a>'
            for l in guide["links"]
        )
        fix_html = (
            '<div class="fix-summary"><dt>Как исправить</dt><dd>'
            f'<p>{html.escape(guide["why"])}</p><ol>'
            + "".join(f"<li>{html.escape(step)}</li>" for step in guide["steps"][:3])
            + f'</ol><p><strong>Как проверить:</strong></p><pre>{html.escape(guide["verify"])}</pre>'
            + f'<p>{links}</p></dd></div>'
        )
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
            {fix_html}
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
.score-head{{display:flex;align-items:center;gap:14px;background:#12161c;border:1px solid #222a35;border-radius:16px;padding:14px;margin:16px 0;}}
.score-grade{{width:52px;height:52px;border:3px solid;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:1.6rem;font-weight:700;}}
.score-label{{color:#9aa7b5;font-size:.85rem;}}
.score-value{{font-size:1.6rem;font-weight:700;}}
.score-value span{{font-size:.9rem;color:#9aa7b5;font-weight:400;}}
.stats span{{display:inline-block;margin:4px 8px 4px 0;padding:6px 10px;border-radius:12px;background:#151a21;}}
.finding{{background:#12161c;border:1px solid #222a35;border-radius:16px;padding:14px;margin:12px 0;box-shadow:0 8px 24px rgba(0,0,0,.25);}}
.badge{{background:#0f766e;color:#fff;padding:2px 8px;border-radius:999px;font-size:.75rem;margin-right:6px;}}
.sev-Critical .badge{{background:#b91c1c;}}
.sev-High .badge{{background:#c2410c;}}
.sev-Medium .badge{{background:#a16207;}}
.sev-Low .badge{{background:#334155;}}
pre{{white-space:pre-wrap;word-break:break-word;background:#0b0d10;padding:8px;border-radius:12px;font-size:.8rem;}}
dt{{color:#9aa7b5;margin-top:8px;font-size:.8rem;}}
dd{{margin:2px 0 0;}}
.fix-summary{{border-top:1px solid #222a35;margin-top:12px;padding-top:4px;}}.fix-summary a{{color:#5eead4;}}.fix-summary p{{margin:6px 0;}}.fix-summary ol{{margin:6px 0;padding-left:22px;}}</style></head><body><div class="wrap">
<h1>Отчёт сканирования #{scan_id}</h1>
<p class="meta">{html.escape(scan['target_url'])} · {MODE_RU.get(scan['mode'], scan['mode'])} · {scan['status']}<br/>
Critical {by.get('Critical',0)} · High {by.get('High',0)} · Medium {by.get('Medium',0)} · Low {by.get('Low',0)} · Info {by.get('Informational',0)}
· {summary.get('duration_seconds','—')} с · находок {summary.get('findings', len(findings))}</p>
{_html_score(scan, findings)}
<div class="stats">
<span>Critical {by.get('Critical',0)}</span>
<span>High {by.get('High',0)}</span>
<span>Medium {by.get('Medium',0)}</span>
<span>Low {by.get('Low',0)}</span>
<span>Info {by.get('Informational',0)}</span>
</div>
{''.join(rows) or '<p>Находок нет</p>'}
</div></body></html>"""
    REPORTS.mkdir(parents=True, exist_ok=True)
    path = REPORTS / f"report-{scan_id}.html"
    path.write_text(doc, encoding="utf-8")
    return path


async def build_pdf_report(scan_id: int) -> Path:
    _ensure_fonts()
    scan = await db.get_scan(scan_id)
    findings = await db.get_findings(scan_id)
    if not scan:
        raise ValueError("scan not found")
    summary = {}
    try:
        summary = json.loads(scan.get("summary_json") or "{}")
    except json.JSONDecodeError:
        pass
    by = summary.get("by_severity") or {}

    path = REPORTS / f"report-{scan_id}.pdf"
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=14 * mm,
        rightMargin=14 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
    )
    styles = getSampleStyleSheet()
    title = ParagraphStyle(
        "T", parent=styles["Heading1"], fontName=_FONT_B, fontSize=18,
        textColor=colors.HexColor("#0f766e"), spaceAfter=6, leading=22,
    )
    meta = ParagraphStyle(
        "M", parent=styles["BodyText"], fontName=_FONT, fontSize=9,
        textColor=colors.HexColor("#475569"), leading=13, spaceAfter=3,
    )
    h2 = ParagraphStyle(
        "H2", parent=styles["Heading2"], fontName=_FONT_B, fontSize=12,
        textColor=colors.HexColor("#0f172a"), spaceBefore=10, spaceAfter=6,
    )
    body = ParagraphStyle(
        "B", parent=styles["BodyText"], fontName=_FONT, fontSize=9, leading=12,
        textColor=colors.HexColor("#1e293b"),
    )
    small = ParagraphStyle(
        "S", parent=body, fontSize=8, textColor=colors.HexColor("#64748b"), leading=11,
    )

    story = [
        Paragraph("BLACKBOX SCANNER", title),
        Paragraph(f"Отчёт сканирования №{scan_id}", h2),
        Paragraph(f"Цель: {html.escape(scan['target_url'])}", meta),
        Paragraph(
            f"Режим: {MODE_RU.get(scan['mode'], scan['mode'])} · Статус: {scan['status']} · "
            f"Длительность: {summary.get('duration_seconds', '—')} с · Находок: {summary.get('findings', len(findings))}",
            meta,
        ),
        Spacer(1, 4),
        HRFlowable(width="100%", thickness=1, color=colors.HexColor("#14b8a6"), spaceAfter=8),
    ]

    sc = report_score(scan, findings)
    if sc:
        pdf_colors = {"A": "#0f766e", "B": "#4d7c0f", "C": "#a16207", "D": "#c2410c", "E": "#ea580c", "F": "#b91c1c"}
        color = pdf_colors.get(sc["grade"], "#475569")
        score_style = ParagraphStyle(
            "SCORE", parent=body, fontName=_FONT_B, fontSize=14, leading=19,
            textColor=colors.HexColor(color),
        )
        score_box = Table(
            [[Paragraph(
                f'Оценка безопасности: {int(sc["score"])} / 100 · {html.escape(sc["grade"])}',
                score_style,
            )]],
            colWidths=[170 * mm], hAlign="LEFT",
        )
        score_box.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
            ("BOX", (0, 0), (-1, -1), 1, colors.HexColor(color)),
            ("LINEBEFORE", (0, 0), (0, -1), 4, colors.HexColor(color)),
            ("LEFTPADDING", (0, 0), (-1, -1), 12),
            ("TOPPADDING", (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ("ROUNDEDCORNERS", [6, 6, 6, 6]),
        ]))
        story.append(score_box)
        story.append(Spacer(1, 10))
    else:
        story.append(Paragraph("Оценка безопасности: нет — скан не завершён", meta))
        story.append(Spacer(1, 8))

    # severity chips as a table
    chip_data = [[
        f"Critical {by.get('Critical', 0)}",
        f"High {by.get('High', 0)}",
        f"Medium {by.get('Medium', 0)}",
        f"Low {by.get('Low', 0)}",
        f"Info {by.get('Informational', 0)}",
    ]]
    chips = Table(chip_data, colWidths=[90, 80, 90, 70, 80])
    chips.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, -1), _FONT_B),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("TEXTCOLOR", (0, 0), (0, 0), colors.white),
        ("TEXTCOLOR", (1, 0), (1, 0), colors.white),
        ("TEXTCOLOR", (2, 0), (2, 0), colors.white),
        ("TEXTCOLOR", (3, 0), (3, 0), colors.white),
        ("TEXTCOLOR", (4, 0), (4, 0), colors.white),
        ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#b91c1c")),
        ("BACKGROUND", (1, 0), (1, 0), colors.HexColor("#c2410c")),
        ("BACKGROUND", (2, 0), (2, 0), colors.HexColor("#a16207")),
        ("BACKGROUND", (3, 0), (3, 0), colors.HexColor("#475569")),
        ("BACKGROUND", (4, 0), (4, 0), colors.HexColor("#0f766e")),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("ROUNDEDCORNERS", [6, 6, 6, 6]),
    ]))
    story.append(chips)
    story.append(Spacer(1, 12))
    story.append(Paragraph("Находки", h2))

    if not findings:
        story.append(Paragraph("Находок нет.", body))
    for f in findings[:250]:
        sev = f.get("severity") or "Informational"
        head = Paragraph(
            f'<font color="#0f766e"><b>{html.escape(SEV_RU.get(sev, sev))}</b></font> · '
            f'{html.escape(f.get("tool") or "")} · {html.escape(f.get("status") or "")}<br/>'
            f'<b>{html.escape(f.get("title") or "")}</b>',
            body,
        )
        bits = []
        if f.get("description"):
            bits.append(Paragraph(html.escape((f["description"] or "")[:800]), small))
        if f.get("url"):
            bits.append(Paragraph(f'URL: {html.escape(f["url"])}', small))
        guide = get_remediation(f)
        fix_lines = (
            f'<b>Как исправить: {html.escape(guide["title"])}</b><br/>'
            f'{html.escape(guide["why"])}<br/>'
            + "<br/>".join(f"{i}. {html.escape(step)}" for i, step in enumerate(guide["steps"][:3], 1))
            + f'<br/><b>Как проверить:</b> {html.escape(guide["verify"])}'
        )
        if guide["links"]:
            first = guide["links"][0]
            fix_lines += (
                f'<br/><link href="{html.escape(first["url"], quote=True)}" color="#0f766e">'
                f'{html.escape(first["label"])}</link>'
            )
        bits.append(Paragraph(fix_lines, small))
        card = Table(
            [[head], *[[b] for b in bits]],
            colWidths=[170 * mm],
        )
        card.setStyle(TableStyle([
            ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#cbd5e1")),
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("LINEBEFORE", (0, 0), (0, -1), 4, SEV_COLOR.get(sev, colors.HexColor("#0f766e"))),
            ("ROUNDEDCORNERS", [8, 8, 8, 8]),
        ]))
        story.append(KeepTogether([card, Spacer(1, 8)]))

    def _footer(canvas, doc_):
        canvas.saveState()
        canvas.setFillColor(colors.HexColor("#94a3b8"))
        canvas.setFont(_FONT, 8)
        canvas.drawString(14 * mm, 10 * mm, "BLACKBOX SCANNER · только для своих целей")
        canvas.drawRightString(A4[0] - 14 * mm, 10 * mm, f"стр. {doc_.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    path.write_bytes(buf.getvalue())
    return path
