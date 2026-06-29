"""Builds the final analysis report and writes it to disk in the requested
format(s): txt (human-readable), json (machine-readable), html (shareable)."""
import json
import os
from datetime import datetime

VERDICT_COLORS = {
    "CRITICAL": "#d32f2f",
    "HIGH": "#f57c00",
    "MEDIUM": "#fbc02d",
    "LOW": "#689f38",
    "MINIMAL / NO OBVIOUS INDICATORS": "#388e3c",
}


def build_report_dict(filepath, mime, label, category, hashes, entropy_val,
                       entropy_verdict_str, indicators, analyzer_result,
                       score, verdict, reasons):
    return {
        "scan_metadata": {
            "tool": "Malyze - Static Malware Triage Tool",
            "scanned_at_utc": datetime.utcnow().isoformat() + "Z",
            "file_name": os.path.basename(filepath),
            "file_size_bytes": os.path.getsize(filepath),
        },
        "identification": {
            "mime_type": mime,
            "detected_type": label,
            "analyzer_category": category,
            "hashes": hashes,
        },
        "entropy": {
            "value": entropy_val,
            "verdict": entropy_verdict_str,
        },
        "string_indicators": indicators,
        "type_specific_analysis": analyzer_result,
        "risk_assessment": {
            "score": score,
            "verdict": verdict,
            "reasons": reasons,
        },
    }


def write_json(report: dict, out_path: str):
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2, default=str)


def write_txt(report: dict, out_path: str):
    lines = []
    meta = report["scan_metadata"]
    ident = report["identification"]
    risk = report["risk_assessment"]

    lines.append("=" * 70)
    lines.append("  MALYZE - STATIC MALWARE TRIAGE REPORT")
    lines.append("=" * 70)
    lines.append(f"File:        {meta['file_name']}")
    lines.append(f"Size:        {meta['file_size_bytes']} bytes")
    lines.append(f"Scanned at:  {meta['scanned_at_utc']}")
    lines.append("")
    lines.append(f"Detected type: {ident['detected_type']} ({ident['mime_type']})")
    lines.append(f"MD5:    {ident['hashes']['md5']}")
    lines.append(f"SHA1:   {ident['hashes']['sha1']}")
    lines.append(f"SHA256: {ident['hashes']['sha256']}")
    lines.append("")
    lines.append(f"Entropy: {report['entropy']['value']} ({report['entropy']['verdict']})")
    lines.append("")
    lines.append("-" * 70)
    lines.append(f"RISK VERDICT: {risk['verdict']}  (score: {risk['score']})")
    lines.append("-" * 70)
    if risk["reasons"]:
        lines.append("Reasons:")
        for r in risk["reasons"]:
            lines.append(f"  - {r}")
    else:
        lines.append("No strong static indicators of malicious behavior were found.")
        lines.append("(Note: this does NOT guarantee the file is safe -- static analysis")
        lines.append(" has limits. Treat unknown files with caution regardless.)")
    lines.append("")

    si = report["string_indicators"]
    if any(si.values()):
        lines.append("-" * 70)
        lines.append("STRING-BASED INDICATORS")
        lines.append("-" * 70)
        for key, val in si.items():
            if val:
                lines.append(f"{key}:")
                for v in (val if isinstance(val, list) else [val]):
                    lines.append(f"  - {v}")
        lines.append("")

    tsa = report["type_specific_analysis"]
    if tsa:
        lines.append("-" * 70)
        lines.append("TYPE-SPECIFIC ANALYSIS")
        lines.append("-" * 70)
        lines.append(json.dumps(tsa, indent=2, default=str))
        lines.append("")

    lines.append("=" * 70)
    lines.append("Disclaimer: heuristic static analysis only. No file execution took")
    lines.append("place. Always verify with multiple tools / a sandboxed VM before")
    lines.append("making final decisions on unknown files.")
    lines.append("=" * 70)

    with open(out_path, "w") as f:
        f.write("\n".join(lines))


def write_html(report: dict, out_path: str):
    meta = report["scan_metadata"]
    ident = report["identification"]
    risk = report["risk_assessment"]
    color = VERDICT_COLORS.get(risk["verdict"], "#888")

    reasons_html = "".join(f"<li>{r}</li>" for r in risk["reasons"]) or "<li>No strong static indicators found.</li>"

    si_html = ""
    for key, val in report["string_indicators"].items():
        if val:
            items = "".join(f"<li>{v}</li>" for v in (val if isinstance(val, list) else [val]))
            si_html += f"<h4>{key}</h4><ul>{items}</ul>"

    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Malyze Report - {meta['file_name']}</title>
<style>
body {{ font-family: -apple-system, Segoe UI, Arial, sans-serif; max-width: 900px; margin: 40px auto; color: #222; }}
.verdict {{ display:inline-block; padding: 8px 18px; border-radius: 6px; color: white; font-weight: bold; background: {color}; }}
table {{ border-collapse: collapse; width: 100%; margin: 10px 0; }}
td, th {{ border: 1px solid #ddd; padding: 6px 10px; text-align: left; }}
pre {{ background: #f5f5f5; padding: 12px; overflow-x: auto; border-radius: 6px; }}
h2 {{ border-bottom: 2px solid #eee; padding-bottom: 6px; }}
.disclaimer {{ color: #888; font-size: 0.85em; margin-top: 30px; }}
</style></head><body>
<h1>🔍 Malyze Static Analysis Report</h1>
<p><b>File:</b> {meta['file_name']} &nbsp; <b>Size:</b> {meta['file_size_bytes']} bytes &nbsp;
<b>Scanned:</b> {meta['scanned_at_utc']}</p>

<h2>Verdict</h2>
<p><span class="verdict">{risk['verdict']}</span> &nbsp; Score: {risk['score']}</p>
<ul>{reasons_html}</ul>

<h2>Identification</h2>
<table>
<tr><th>Detected Type</th><td>{ident['detected_type']} ({ident['mime_type']})</td></tr>
<tr><th>MD5</th><td>{ident['hashes']['md5']}</td></tr>
<tr><th>SHA1</th><td>{ident['hashes']['sha1']}</td></tr>
<tr><th>SHA256</th><td>{ident['hashes']['sha256']}</td></tr>
<tr><th>Entropy</th><td>{report['entropy']['value']} ({report['entropy']['verdict']})</td></tr>
</table>

<h2>String-Based Indicators</h2>
{si_html or "<p>None found.</p>"}

<h2>Type-Specific Analysis</h2>
<pre>{json.dumps(report['type_specific_analysis'], indent=2, default=str)}</pre>

<p class="disclaimer">Disclaimer: heuristic static analysis only. No file execution took place.
Always verify with multiple tools / a sandboxed VM before making final decisions on unknown files.</p>
</body></html>"""

    with open(out_path, "w") as f:
        f.write(html)
