
import os
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)


def generate_security_report(data):

    os.makedirs("reports", exist_ok=True)

    report_path = os.path.join(
        "reports",
        "security_report.pdf"
    )

    document = SimpleDocTemplate(
        report_path,
        pagesize=A4,
        rightMargin=35,
        leftMargin=35,
        topMargin=45,
        bottomMargin=45
    )

    styles = getSampleStyleSheet()

    navy = colors.HexColor("#17365D")
    light_blue = colors.HexColor("#DCE6F1")

    title_style = ParagraphStyle(
        "CoverTitle",
        parent=styles["Title"],
        fontSize=27,
        leading=34,
        textColor=navy,
        alignment=TA_CENTER,
        spaceAfter=15
    )

    subtitle_style = ParagraphStyle(
        "CoverSubtitle",
        parent=styles["Normal"],
        fontSize=13,
        alignment=TA_CENTER,
        textColor=colors.HexColor("#444444"),
        leading=20
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=navy,
        spaceBefore=14,
        spaceAfter=8
    )

    story = []

    logs = data.get("logs", [])
    alerts = data.get("alerts", [])
    ip_stats = data.get("ip_stats", {})

    failed_count = data.get("failed_count", 0)
    success_count = data.get("success_count", 0)

    # COVER PAGE

    story.append(Spacer(1, 1.2 * inch))

    story.append(
        Paragraph("CYBERSECURITY PROJECT REPORT", subtitle_style)
    )

    story.append(Spacer(1, 0.4 * inch))

    story.append(
        Paragraph("LINUX LOG ANALYZER", title_style)
    )

    story.append(
        Paragraph(
            "Brute Force Detection &amp;<br/>"
            "Security Monitoring System",
            subtitle_style
        )
    )

    story.append(Spacer(1, 0.8 * inch))

    cover_data = [
        ["PROJECT DETAILS", ""],
        ["Prepared By", "Avi Maurya"],
        ["Category", "Cybersecurity - Blue Team / SOC"],
        ["Technology", "Python, Flask, SQLite"],
        ["Frontend", "HTML, CSS, JavaScript"],
        ["Report Generated", datetime.now().strftime("%d-%m-%Y %H:%M:%S")]
    ]

    cover_table = Table(
        cover_data,
        colWidths=[2 * inch, 3.7 * inch]
    )

    cover_table.setStyle(TableStyle([
        ("SPAN", (0, 0), (-1, 0)),
        ("BACKGROUND", (0, 0), (-1, 0), navy),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (-1, -1), light_blue),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.white),
        ("PADDING", (0, 0), (-1, -1), 10),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (0, -1), "Helvetica-Bold")
    ]))

    story.append(cover_table)

    story.append(Spacer(1, 0.8 * inch))

    story.append(
        Paragraph(
            "A defensive security tool for analyzing Linux "
            "authentication logs and identifying suspicious login patterns.",
            subtitle_style
        )
    )

    story.append(PageBreak())

    # EXECUTIVE SUMMARY

    story.append(
        Paragraph("EXECUTIVE SUMMARY", title_style)
    )

    story.append(
        Paragraph(
            "This project analyzes Linux authentication log data "
            "to identify suspicious login activity. It detects "
            "possible brute-force attempts, password spraying "
            "patterns and successful logins following repeated failures. "
            "Detected patterns are also mapped to relevant MITRE ATT&CK "
            "techniques for security analysis.",
            styles["Normal"]
        )
    )

    story.append(Spacer(1, 15))

    story.append(
        Paragraph("1. Login Activity Summary", heading_style)
    )

    summary_data = [
        ["Metric", "Count"],
        ["Total Login Events", str(len(logs))],
        ["Failed Logins", str(failed_count)],
        ["Successful Logins", str(success_count)],
        ["Security Alerts", str(len(alerts))]
    ]

    summary_table = Table(
        summary_data,
        colWidths=[3.5 * inch, 2 * inch]
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), navy),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8)
    ]))

    story.append(summary_table)

    # SECURITY ALERTS

    story.append(
        Paragraph("2. Security Alerts", heading_style)
    )

    alert_data = [[
        "IP Address",
        "Alert Type",
        "Severity",
        "Attempts"
    ]]

    for alert in alerts:
        alert_data.append([
            str(alert.get("ip", "N/A")),
            Paragraph(
                str(alert.get("alert", "N/A")),
                styles["Normal"]
            ),
            str(alert.get("severity", "N/A")),
            str(alert.get("failed_attempts", "N/A"))
        ])

    alert_table = Table(
        alert_data,
        colWidths=[1.3 * inch, 2.2 * inch, 1 * inch, 1.1 * inch],
        repeatRows=1
    )

    alert_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), navy),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("PADDING", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(alert_table)

    # MITRE ATT&CK ANALYSIS

    story.append(
        Paragraph("3. MITRE ATT&amp;CK Analysis", heading_style)
    )

    mitre_data = [[
        "IP Address",
        "Technique ID",
        "Technique Name",
        "Tactic"
    ]]

    for alert in alerts:

        if alert.get("mitre_id"):

            mitre_data.append([
                str(alert.get("ip", "N/A")),
                str(alert.get("mitre_id", "N/A")),
                Paragraph(
                    str(alert.get("mitre_name", "N/A")),
                    styles["Normal"]
                ),
                str(alert.get("mitre_tactic", "N/A"))
            ])

    if len(mitre_data) == 1:
        mitre_data.append([
            "N/A",
            "N/A",
            "No MITRE mapping available",
            "N/A"
        ])

    mitre_table = Table(
        mitre_data,
        colWidths=[
            1.3 * inch,
            1.1 * inch,
            2 * inch,
            1.1 * inch
        ],
        repeatRows=1
    )

    mitre_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), navy),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("PADDING", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(mitre_table)

    story.append(Spacer(1, 8))

    story.append(
        Paragraph(
            'MITRE ATT&amp;CK is a knowledge base of adversary '
            'tactics and techniques. These mappings indicate '
            'relevant detected patterns, not confirmed attacker behavior.',
            styles["Italic"]
        )
    )

    for alert in alerts:

        if alert.get("mitre_id") and alert.get("mitre_url"):

            reference_text = (
                f'{alert.get("mitre_id")} - '
                f'<link href="{alert.get("mitre_url")}">'
                'Official MITRE ATT&amp;CK Reference</link>'
            )

            story.append(
                Paragraph(reference_text, styles["Normal"])
            )

    # IP ANALYSIS

    story.append(
        Paragraph("4. IP-wise Attack Analysis", heading_style)
    )

    ip_data = [[
        "IP Address",
        "Failed Logins",
        "Successful Logins"
    ]]

    for ip, stats in ip_stats.items():
        ip_data.append([
            str(ip),
            str(stats.get("failed", 0)),
            str(stats.get("successful", 0))
        ])

    ip_table = Table(
        ip_data,
        colWidths=[2.2 * inch, 1.7 * inch, 1.7 * inch],
        repeatRows=1
    )

    ip_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), navy),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 7)
    ]))

    story.append(ip_table)

    # LOGIN DETAILS

    story.append(
        Paragraph("5. Login Event Details", heading_style)
    )

    login_data = [[
        "Line",
        "Timestamp",
        "Event",
        "Username",
        "IP Address"
    ]]

    for log in logs:
        login_data.append([
            str(log.get("line", "")),
            str(log.get("timestamp", "")),
            str(log.get("event", "")),
            str(log.get("username", "")),
            str(log.get("ip", ""))
        ])

    login_table = Table(
        login_data,
        colWidths=[
            0.45 * inch,
            1.15 * inch,
            1.2 * inch,
            1.05 * inch,
            1.5 * inch
        ],
        repeatRows=1
    )

    login_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), navy),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("PADDING", (0, 0), (-1, -1), 5)
    ]))

    story.append(login_table)

    story.append(Spacer(1, 20))

    story.append(
        Paragraph(
            "Note: This report is generated from the available "
            "authentication log data. Alerts represent detected "
            "patterns and should be investigated before concluding "
            "that an actual attack occurred.",
            styles["Italic"]
        )
    )

    # PAGE NUMBER

    def add_page_number(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 9)
        canvas.setFillColor(colors.grey)
        canvas.drawRightString(
            A4[0] - 35,
            22,
            f"Page {doc.page}"
        )
        canvas.restoreState()

    document.build(
        story,
        onFirstPage=add_page_number,
        onLaterPages=add_page_number
    )

    return report_path
