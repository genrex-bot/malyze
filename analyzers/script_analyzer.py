"""Static analysis for plaintext script files. These are common droppers
(malicious .js/.vbs email attachments, PowerShell downloaders, malicious
shell/batch scripts). Heuristics focus on obfuscation + execution patterns."""
import re
import base64

OBFUSCATION_PATTERNS = [
    r"fromCharCode", r"unescape\(", r"eval\(", r"String\.fromCharCode",
    r"-EncodedCommand", r"-enc\s", r"FromBase64String", r"\[Convert\]",
    r"ActiveXObject", r"WScript\.Shell", r"Invoke-Expression", r"IEX\s*\(",
    r"Shell\(", r"Exec\(", r"base64\s*-d", r"(?:\\x[0-9a-fA-F]{2}){5,}",  # long hex chains
]

LONG_B64_RE = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")


def analyze_script(filepath):
    result = {}
    findings = {}

    with open(filepath, "rb") as f:
        raw = f.read(500_000)
    text = raw.decode(errors="ignore")

    result["line_count"] = text.count("\n") + 1
    result["char_count"] = len(text)

    found_patterns = sorted({p for p in OBFUSCATION_PATTERNS if re.search(p, text)})
    result["obfuscation_patterns_found"] = found_patterns
    if found_patterns:
        findings["suspicious_keywords"] = ", ".join(found_patterns[:8])

    long_b64_blobs = LONG_B64_RE.findall(text)
    result["long_base64_blob_count"] = len(long_b64_blobs)
    decoded_sample = None
    if long_b64_blobs:
        try:
            decoded_sample = base64.b64decode(long_b64_blobs[0] + "===").decode(errors="ignore")[:200]
        except Exception:
            decoded_sample = None
    result["decoded_base64_sample"] = decoded_sample
    if len(long_b64_blobs) >= 1:
        findings.setdefault("suspicious_keywords", "long base64-encoded blob present (possible payload)")

    # Average line length - minified/obfuscated scripts often have very long single lines
    lines = text.split("\n")
    avg_len = sum(len(l) for l in lines) / max(len(lines), 1)
    result["avg_line_length"] = round(avg_len, 1)
    if avg_len > 500:
        findings.setdefault("suspicious_keywords", "abnormally long lines (possible minification/obfuscation)")

    return result, findings
