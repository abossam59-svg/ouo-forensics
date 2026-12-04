"""
OUO-Forensics — Report Generator
Generates HTML and JSON reports from an investigation.
"""

import json
import os
from datetime import datetime
from .evidence import Investigation, EvidenceType


def generate_html_report(inv: Investigation, output_dir: str = None) -> str:
    if output_dir is None:
        output_dir = os.path.join(
            os.path.dirname(os.path.dirname(__file__)),
            "output", "investigations", inv.case_id
        )
    os.makedirs(output_dir, exist_ok=True)

    accounts = inv.find_by_type(EvidenceType.ACCOUNT)
    emails = inv.find_by_type(EvidenceType.EMAIL)
    phones = inv.find_by_type(EvidenceType.PHONE)
    ips = inv.find_by_type(EvidenceType.IP)
    breaches = inv.find_by_type(EvidenceType.BREACH)
    images = inv.find_by_type(EvidenceType.IMAGE)

    def _evidence_rows(evidence_list):
        rows = ""
        for e in evidence_list:
            conf_color = {
                "low": "#f59e0b", "medium": "#3b82f6",
                "high": "#10b981", "confirmed": "#22c55e"
            }.get(e.confidence.value, "#6b7280")
            rows += f"""
            <tr>
                <td>{e.source}</td>
                <td>{e.value}</td>
                <td>{e.description}</td>
                <td><span style="color:{conf_color};font-weight:bold">{e.confidence.value.upper()}</span></td>
                <td>{e.timestamp[:19]}</td>
            </tr>"""
        return rows

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>OUO-Forensics | {inv.case_id}</title>
<style>
:root {{
    --bg: #0a0a0a; --surface: #141414; --border: #2a2a2a;
    --text: #e0e0e0; --dim: #888; --accent: #22c55e;
}}
* {{ margin:0; padding:0; box-sizing:border-box; }}
body {{ background:var(--bg); color:var(--text); font-family:'Courier New',monospace; padding:24px; }}
.header {{ border-bottom:2px solid var(--accent); padding-bottom:16px; margin-bottom:24px; }}
.header h1 {{ color:var(--accent); font-size:24px; }}
.header .meta {{ color:var(--dim); margin-top:8px; }}
.section {{ background:var(--surface); border:1px solid var(--border); border-radius:8px; padding:16px; margin-bottom:16px; }}
.section h2 {{ color:var(--accent); margin-bottom:12px; font-size:18px; }}
.stats {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:24px; }}
.stat {{ background:var(--surface); border:1px solid var(--border); border-radius:8px; padding:16px; text-align:center; }}
.stat .num {{ font-size:32px; color:var(--accent); font-weight:bold; }}
.stat .label {{ color:var(--dim); font-size:12px; margin-top:4px; }}
table {{ width:100%; border-collapse:collapse; }}
th,td {{ padding:8px 12px; text-align:left; border-bottom:1px solid var(--border); font-size:13px; }}
th {{ color:var(--accent); }}
.tag {{ display:inline-block; background:var(--border); color:var(--text); padding:2px 8px; border-radius:4px; margin:2px; font-size:11px; }}
</style>
</head>
<body>
<div class="header">
    <h1>OUO-FORENSICS REPORT</h1>
    <div class="meta">
        Case: {inv.case_id} | Target: {inv.target_input} ({inv.target_type}) |
        Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}
    </div>
</div>

<div class="stats">
    <div class="stat"><div class="num">{len(inv.evidence)}</div><div class="label">Total Findings</div></div>
    <div class="stat"><div class="num">{len(accounts)}</div><div class="label">Accounts</div></div>
    <div class="stat"><div class="num">{len(breaches)}</div><div class="label">Breaches</div></div>
    <div class="stat"><div class="num">{len(ips)}</div><div class="label">IPs</div></div>
    <div class="stat"><div class="num">{len(phones)}</div><div class="label">Phones</div></div>
    <div class="stat"><div class="num">{len(images)}</div><div class="label">Images</div></div>
</div>

<div class="section">
    <h2>Accounts Found ({len(accounts)})</h2>
    <table>
        <tr><th>Source</th><th>Value</th><th>Details</th><th>Confidence</th><th>Time</th></tr>
        {_evidence_rows(accounts)}
    </table>
</div>

<div class="section">
    <h2>Breach Analysis ({len(breaches)})</h2>
    <table>
        <tr><th>Source</th><th>Value</th><th>Details</th><th>Confidence</th><th>Time</th></tr>
        {_evidence_rows(breaches)}
    </table>
</div>

<div class="section">
    <h2>All Evidence ({len(inv.evidence)})</h2>
    <table>
        <tr><th>Source</th><th>Value</th><th>Details</th><th>Confidence</th><th>Time</th></tr>
        {_evidence_rows(inv.evidence)}
    </table>
</div>

<div style="text-align:center;color:var(--dim);margin-top:24px;font-size:11px;">
    OUO-Forensics | Digital Investigation Suite | {datetime.now().year}
</div>
</body>
</html>"""

    path = os.path.join(output_dir, "report.html")
    with open(path, 'w', encoding='utf-8') as f:
        f.write(html)
    return path


def generate_json_report(inv: Investigation, output_dir: str = None) -> str:
    if output_dir is None:
        output_dir = os.path.join(
            os.path.dirname(os.path.dirname(__file__)),
            "output", "investigations", inv.case_id
        )
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, "report.json")
    data = {
        "investigation": inv.summary,
        "evidence": [e.to_dict() for e in inv.evidence]
    }
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    return path
