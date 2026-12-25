import io
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict
import openpyxl
from openpyxl.styles import Alignment, Font, PatternFill
from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from proxy.audit import fetch_recent_events
from proxy.policy import load_policy
from proxy.scanner import load_lockfile

app = FastAPI(title="MCP Guard Proxy — Runtime Agentic Security & Governance Console", version="1.0.0")

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def serve_ui() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/telemetry")
def get_telemetry(limit: int = 100) -> JSONResponse:
    events = fetch_recent_events(limit=limit)
    total = len(events)
    blocked = sum(1 for e in events if e["decision"] in ("BLOCK", "RUG_PULL_ALERT"))
    rug_pulls = sum(1 for e in events if e["decision"] == "RUG_PULL_ALERT")
    allowed = sum(1 for e in events if e["decision"] == "ALLOW")

    return JSONResponse(
        {
            "summary": {
                "total_events": total,
                "allowed_events": allowed,
                "blocked_events": blocked,
                "rug_pull_alerts": rug_pulls,
                "block_rate_pct": round((blocked / total) * 100, 1) if total else 0.0,
            },
            "policy": load_policy(),
            "pinned_tools": load_lockfile(),
            "events": events,
        }
    )


@app.get("/api/export-xlsx")
def export_audit_excel() -> Response:
    events = fetch_recent_events(limit=500)
    pinned = load_lockfile()
    policy = load_policy()

    wb = openpyxl.Workbook()
    header_fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
    allow_fill = PatternFill(start_color="DCFCE7", end_color="DCFCE7", fill_type="solid")
    block_fill = PatternFill(start_color="FEE2E2", end_color="FEE2E2", fill_type="solid")

    # Tab 1: Executive Governance Summary
    ws_sum = wb.active
    ws_sum.title = "Executive_Summary"
    ws_sum.append(["MCP Guard Proxy — Runtime Agentic Security & GxP Audit Report"])
    ws_sum["A1"].font = Font(size=14, bold=True, color="0F172A")
    ws_sum.append([])
    total = len(events)
    blocked = sum(1 for e in events if e["decision"] in ("BLOCK", "RUG_PULL_ALERT"))
    meta = [
        ("Report Generated (UTC)", datetime.now(timezone.utc).isoformat()),
        ("Active Policy Name", policy.get("policy_name", "Default")),
        ("Enforcement Mode", policy.get("mode", "enforce").upper()),
        ("Total Intercepted JSON-RPC Frames", total),
        ("Allowed Frames", total - blocked),
        ("Blocked Attacks / Policy Violations", blocked),
        ("Pinned Tools in Lockfile", len(pinned)),
        ("Compliance Alignment", "OWASP MCP Top 10 | ISO/IEC 42001 A.6.2.6 & A.8.4 | 21 CFR Part 11 Audit Trail"),
    ]
    for k, v in meta:
        ws_sum.append([k, v])
        ws_sum.cell(ws_sum.max_row, 1).font = Font(bold=True)
    ws_sum.column_dimensions["A"].width = 36
    ws_sum.column_dimensions["B"].width = 65

    # Tab 2: Pinned Tool Schema Lockfile
    ws_pin = wb.create_sheet("Pinned_Tool_Schemas")
    ws_pin.append(["Tool Name", "Approved SHA-256 Digest", "Integrity Status"])
    for cell in ws_pin[1]:
        cell.fill = header_fill
        cell.font = Font(color="FFFFFF", bold=True)
    for t_name, digest in pinned.items():
        ws_pin.append([t_name, digest, "VERIFIED_BASELINE"])
    ws_pin.column_dimensions["A"].width = 28
    ws_pin.column_dimensions["B"].width = 68
    ws_pin.column_dimensions["C"].width = 22

    # Tab 3: Forensic JSON-RPC Event Log
    ws_log = wb.create_sheet("Runtime_Audit_Log")
    ws_log.append(["Event ID", "Timestamp (UTC)", "Direction", "Method", "Tool Name", "Decision", "Severity", "Security Finding", "Redacted Payload"])
    for cell in ws_log[1]:
        cell.fill = header_fill
        cell.font = Font(color="FFFFFF", bold=True)

    for ev in events:
        ws_log.append([
            ev["id"],
            ev["timestamp"],
            ev["direction"],
            ev["method"],
            ev["tool_name"] or "-",
            ev["decision"],
            ev["severity"],
            ev["reason"],
            ev["payload_sanitized"],
        ])
        dec_cell = ws_log.cell(ws_log.max_row, 6)
        is_allow = ev["decision"] == "ALLOW"
        dec_cell.fill = allow_fill if is_allow else block_fill
        dec_cell.font = Font(bold=True, color="166534" if is_allow else "991B1B")
        for c in ws_log[ws_log.max_row]:
            c.alignment = Alignment(wrap_text=True, vertical="top")

    for idx, w in enumerate([10, 26, 16, 14, 18, 16, 12, 46, 54], start=1):
        ws_log.column_dimensions[openpyxl.utils.get_column_letter(idx)].width = w

    buf = io.BytesIO()
    wb.save(buf)
    filename = f"MCP_Guard_Audit_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.xlsx"
    return Response(
        content=buf.getvalue(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )