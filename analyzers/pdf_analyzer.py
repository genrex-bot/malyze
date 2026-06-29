"""Static analysis for PDF files. PDFs can carry malware via embedded
JavaScript, automatic actions (OpenAction/Launch), or embedded files.
This works directly on raw bytes/keywords rather than fully parsing the
PDF object graph, which is more robust against malformed/evasive PDFs."""
import re
import zlib

KEY_INDICATORS = {
    "javascript": rb"/JavaScript|/JS\b",
    "openaction": rb"/OpenAction",
    "launch_action": rb"/Launch",
    "embedded_file": rb"/EmbeddedFile",
    "embedded_filespec": rb"/Filespec",
    "uri_action": rb"/URI\s*\(",
    "richmedia": rb"/RichMedia",
    "acroform": rb"/AcroForm",
    "objstm_obfuscation": rb"/ObjStm",
}


def _try_decompress_streams(data: bytes) -> bytes:
    """Many PDFs compress object streams with FlateDecode; malicious JS is
    often hidden inside. Best-effort decompression of all streams, concatenated,
    so keyword search also covers obfuscated content."""
    out = []
    for m in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.DOTALL):
        chunk = m.group(1)
        try:
            out.append(zlib.decompress(chunk))
        except Exception:
            continue
    return b"\n".join(out)


def analyze_pdf(filepath):
    result = {}
    findings = {}

    with open(filepath, "rb") as f:
        data = f.read()

    decompressed = _try_decompress_streams(data)
    full = data + b"\n" + decompressed

    hits = {}
    for key, pattern in KEY_INDICATORS.items():
        count = len(re.findall(pattern, full))
        if count:
            hits[key] = count

    result["indicator_counts"] = hits
    result["page_count_approx"] = len(re.findall(rb"/Type\s*/Page\b", data))
    result["object_count_approx"] = len(re.findall(rb"\d+\s+\d+\s+obj", data))

    if hits.get("javascript"):
        findings["pdf_javascript"] = True
    if hits.get("openaction") or hits.get("launch_action"):
        findings["pdf_autoaction"] = True

    # Extract any URIs for the report
    uris = sorted(set(m.decode(errors="ignore") for m in re.findall(rb"/URI\s*\((.*?)\)", full)))
    result["uris_found"] = uris[:30]

    return result, findings
