import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List
from xml.sax.saxutils import escape

from motor.motor_asyncio import AsyncIOMotorDatabase
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.config import get_settings


def _fmt_dt(value: Any) -> str:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return str(value or "N/A")


def _severity_color(severity: str) -> colors.Color:
    mapping = {
        "Critical": colors.HexColor("#DC2626"),
        "High": colors.HexColor("#EA580C"),
        "Medium": colors.HexColor("#D97706"),
        "Low": colors.HexColor("#0284C7"),
    }
    return mapping.get(severity, colors.HexColor("#334155"))


def _build_pdf_sync(incident: Dict[str, Any], report_id: str, output_path: Path) -> int:
    """Render an enterprise-styled SOC incident report PDF using ReportLab."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=LETTER,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=f"CyberSentry Incident Report - {incident.get('incident_id')}",
    )

    styles = getSampleStyleSheet()
    navy = colors.HexColor("#0F172A")
    cyan = colors.HexColor("#0891B2")
    slate = colors.HexColor("#334155")
    light_bg = colors.HexColor("#F1F5F9")

    title_style = ParagraphStyle(
        "CS_Title",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.white,
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "CS_Sub",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=colors.HexColor("#BAE6FD"),
    )
    section_style = ParagraphStyle(
        "CS_Section",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=navy,
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "CS_Body",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13.5,
        textColor=slate,
    )
    small_style = ParagraphStyle(
        "CS_Small",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=11.5,
        textColor=slate,
    )

    story: List[Any] = []

    # Header banner
    header_table = Table(
        [
            [
                Paragraph("CyberSentry SOC Incident Report", title_style),
                Paragraph(f"Report ID: {escape(report_id)}", subtitle_style),
            ],
            [
                Paragraph(
                    f"Automated Threat Detection & AI Investigation Summary — {escape(str(incident.get('incident_id', '')))}",
                    subtitle_style,
                ),
                Paragraph(f"Generated: {_fmt_dt(datetime.now(timezone.utc))}", subtitle_style),
            ],
        ],
        colWidths=[4.7 * inch, 2.5 * inch],
    )
    header_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), navy),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (-1, 0), 10),
                ("BOTTOMPADDING", (0, -1), (-1, -1), 10),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("ALIGN", (1, 0), (1, -1), "RIGHT"),
            ]
        )
    )
    story.append(header_table)
    story.append(Spacer(1, 12))

    # Incident Metadata Summary Table
    sev = str(incident.get("severity", "Medium"))
    meta_rows = [
        ["Incident ID", str(incident.get("incident_id", "N/A")), "Severity Level", sev],
        ["Detection Timestamp", _fmt_dt(incident.get("detected_at")), "Status", str(incident.get("status", "N/A"))],
        ["Source IP", str(incident.get("source_ip", "unknown")), "Target Host", str(incident.get("host", "unknown"))],
        ["Target User", str(incident.get("username", "unknown")), "Rule Triggered", str(incident.get("rule_name", "N/A"))],
    ]
    meta_table = Table(meta_rows, colWidths=[1.35 * inch, 2.25 * inch, 1.35 * inch, 2.25 * inch])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), light_bg),
                ("BACKGROUND", (2, 0), (2, -1), light_bg),
                ("TEXTCOLOR", (0, 0), (-1, -1), navy),
                ("TEXTCOLOR", (3, 0), (3, 0), _severity_color(sev)),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTNAME", (3, 0), (3, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 10))

    # Attack Classification & MITRE ATT&CK
    story.append(Paragraph("1. Attack Classification & MITRE ATT&CK Mapping", section_style))
    ai = incident.get("ai_investigation") or {}
    attack_type = ai.get("possible_attack_type") or incident.get("title") or "Suspicious Security Activity"
    story.append(Paragraph(f"<b>Classification:</b> {escape(str(attack_type))}", body_style))
    story.append(
        Paragraph(
            f"<b>Evidence Assessment:</b> {escape(str(incident.get('evidence_certainty', 'suspicious_indicator')).replace('_', ' ').title())} "
            "(Indicators suggest suspicious behavior; confirm with human analyst review before declaring a breach.)",
            body_style,
        )
    )
    story.append(Spacer(1, 6))

    mitre = incident.get("mitre_techniques") or []
    if mitre:
        mitre_rows = [["Technique ID", "Technique Name", "MITRE Tactic"]] + [
            [t.get("id", ""), t.get("name", ""), t.get("tactic", "")] for t in mitre
        ]
        mitre_table = Table(mitre_rows, colWidths=[1.2 * inch, 3.3 * inch, 2.7 * inch])
        mitre_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), cyan),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(mitre_table)

    # AI Investigation Section
    story.append(Paragraph("2. AI-Assisted Threat Investigation", section_style))
    source_label = "OpenAI API" if ai.get("analysis_source") == "openai" else "Offline Rule-Based Fallback Engine"
    story.append(
        Paragraph(
            f"<b>Analysis Engine:</b> {escape(source_label)} ({escape(str(ai.get('model_used', 'N/A')))}) &nbsp;|&nbsp; "
            f"<b>Confidence:</b> {escape(str(ai.get('confidence_level', 'Moderate')))}",
            body_style,
        )
    )
    story.append(Spacer(1, 4))
    story.append(Paragraph(f"<b>Why Activity Is Suspicious:</b> {escape(str(ai.get('why_suspicious', 'N/A')))}", body_style))
    story.append(Spacer(1, 4))
    story.append(Paragraph(f"<b>Threat Assessment:</b> {escape(str(ai.get('threat_assessment', 'N/A')))}", body_style))

    # Event Evidence Details
    story.append(Paragraph("3. Event Evidence Details", section_style))
    ev_rows = [["Timestamp", "Event ID", "Source IP", "User", "Summary"]]
    for ev in (incident.get("event_summary") or [])[:8]:
        ev_rows.append(
            [
                Paragraph(escape(str(ev.get("timestamp", ""))[:19]), small_style),
                Paragraph(escape(str(ev.get("event_id", ""))), small_style),
                Paragraph(escape(str(ev.get("source_ip", ""))), small_style),
                Paragraph(escape(str(ev.get("username", ""))), small_style),
                Paragraph(escape(str(ev.get("message", ""))[:110]), small_style),
            ]
        )
    ev_table = Table(ev_rows, colWidths=[1.35 * inch, 0.75 * inch, 1.05 * inch, 0.95 * inch, 3.1 * inch])
    ev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(ev_table)

    # Recommended Remediation Steps
    story.append(Paragraph("4. Recommended Remediation Steps (Human Approval Required)", section_style))
    actions = ai.get("recommended_actions") or []
    if actions:
        for idx, act in enumerate(actions, start=1):
            story.append(
                Paragraph(
                    f"<b>{idx}. [{escape(str(act.get('priority', 'High')))}]</b> {escape(str(act.get('action', '')))}<br/>"
                    f"<i>Rationale:</i> {escape(str(act.get('rationale', '')))} "
                    "<i>(Requires human SOC analyst approval; no destructive action executed automatically.)</i>",
                    body_style,
                )
            )
            story.append(Spacer(1, 4))
    else:
        story.append(Paragraph("Review raw logs and verify activity with the asset owner.", body_style))

    doc.build(story)
    return output_path.stat().st_size


async def generate_incident_pdf_report(
    db: AsyncIOMotorDatabase,
    incident: Dict[str, Any],
    auto_generated: bool = True,
) -> Dict[str, Any]:
    """Generate a PDF report for an incident and persist metadata in MongoDB."""
    import asyncio

    settings = get_settings()
    report_id = f"RPT-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    file_name = f"{report_id}_{incident['incident_id']}.pdf"
    output_path = Path(settings.REPORTS_DIR) / file_name

    size_bytes = await asyncio.to_thread(_build_pdf_sync, incident, report_id, output_path)
    now = datetime.now(timezone.utc)

    record: Dict[str, Any] = {
        "report_id": report_id,
        "incident_id": incident["incident_id"],
        "title": incident["title"],
        "severity": incident["severity"],
        "source_ip": incident.get("source_ip", "unknown"),
        "generated_at": now,
        "file_name": file_name,
        "file_path": str(output_path),
        "file_size_bytes": size_bytes,
        "auto_generated": auto_generated,
        "is_demo": bool(incident.get("is_demo", False)),
    }
    await db.reports.insert_one(record)
    await db.incidents.update_one(
        {"incident_id": incident["incident_id"]},
        {"$set": {"report_id": report_id, "updated_at": now}},
    )
    return record
