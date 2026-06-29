"""Static analysis for modern Office documents (OOXML zip-based: docx/xlsx/pptx
and their macro-enabled variants). Looks for embedded VBA macro projects and
suspicious relationships (remote template injection, OLE objects)."""
import zipfile
import re

SUSPICIOUS_MACRO_KEYWORDS = [
    "AutoOpen", "AutoExec", "Document_Open", "Workbook_Open", "Shell",
    "WScript.Shell", "CreateObject", "URLDownloadToFile", "Run(", "Exec(",
    "Environ(", "Chr(", "powershell",
]


def analyze_office(filepath):
    result = {}
    findings = {}

    try:
        zf = zipfile.ZipFile(filepath)
    except Exception as e:
        return {"error": f"Not a valid OOXML zip: {e}"}, {}

    names = zf.namelist()
    has_vba = any("vbaProject.bin" in n for n in names)
    result["has_vba_macros"] = has_vba

    embedded_objects = [n for n in names if "embeddings/" in n or n.lower().endswith((".ole", ".bin"))]
    result["embedded_objects"] = embedded_objects[:20]

    # Remote template injection check (relationship pointing to external URL)
    remote_targets = []
    for n in names:
        if n.endswith(".rels"):
            try:
                content = zf.read(n).decode(errors="ignore")
                remote_targets += re.findall(r'Target="(https?://[^"]+)"', content)
            except Exception:
                pass
    result["remote_relationship_targets"] = sorted(set(remote_targets))[:20]

    macro_keyword_hits = []
    if has_vba:
        findings["office_macros"] = True
        try:
            raw = zf.read([n for n in names if "vbaProject.bin" in n][0])
            text = raw.decode("latin-1", errors="ignore")
            macro_keyword_hits = sorted({kw for kw in SUSPICIOUS_MACRO_KEYWORDS if kw.lower() in text.lower()})
        except Exception:
            pass
    result["macro_suspicious_keywords"] = macro_keyword_hits
    if macro_keyword_hits:
        findings["suspicious_keywords"] = ", ".join(macro_keyword_hits[:8])

    if remote_targets:
        findings.setdefault("suspicious_keywords", "remote template/relationship target found")

    zf.close()
    return result, findings
