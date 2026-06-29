"""Extracts printable strings from a file and flags suspicious indicators:
URLs, IPs, known malicious API call names, obfuscation patterns, etc.
This mirrors what a human analyst does with `strings` + grep, just automated.
"""
import re

MIN_STRING_LEN = 5

# Patterns
URL_RE = re.compile(rb"https?://[\w\-\.:/%?=&#]+", re.IGNORECASE)
IP_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_RE = re.compile(rb"[\w\.-]+@[\w\.-]+\.\w+")

# Suspicious API / function names commonly seen in malware (Windows + generic)
SUSPICIOUS_APIS = [
    "VirtualAlloc", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
    "SetWindowsHookEx", "GetProcAddress", "LoadLibraryA", "LoadLibraryW",
    "RegCreateKey", "RegSetValue", "ShellExecute", "WinExec", "URLDownloadToFile",
    "InternetOpenUrl", "CryptEncrypt", "CreateToolhelp32Snapshot", "NtUnmapViewOfSection",
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "AdjustTokenPrivileges",
    "CreateProcessA", "CreateProcessW", "WriteFile", "DeleteFile", "MoveFileEx",
]

# Suspicious shell/script keywords (LOLBins, downloaders, droppers, obfuscation)
SUSPICIOUS_KEYWORDS = [
    "powershell", "-enc ", "-EncodedCommand", "IEX", "Invoke-Expression",
    "mshta", "certutil", "bitsadmin", "regsvr32", "rundll32", "wscript", "cscript",
    "schtasks", "vssadmin delete shadows", "cmd.exe /c", "/bin/sh -c", "base64 -d",
    "eval(", "exec(", "document.write(unescape", "fromCharCode", "ActiveXObject",
    "WScript.Shell", "AutoOpen", "Auto_Open", "Shell(", "vbaProject",
]

SUSPICIOUS_TLDS = (".tk", ".ru", ".cn", ".xyz", ".top", ".info", ".biz")


def extract_strings(filepath, min_len=MIN_STRING_LEN, limit=200_000):
    """Extract ASCII + UTF-16LE printable strings from a binary file."""
    with open(filepath, "rb") as f:
        data = f.read(limit)
    return extract_strings_from_bytes(data, min_len=min_len)


def extract_strings_from_bytes(data, min_len=MIN_STRING_LEN):
    """Same as extract_strings but operates on an in-memory bytes blob
    (used for scanning individual files inside an archive, e.g. APK/ZIP members)."""
    ascii_pattern = re.compile(rb"[ -~]{%d,}" % min_len)
    ascii_strings = [m.decode(errors="ignore") for m in ascii_pattern.findall(data)]

    # crude UTF-16LE extraction (common in Windows binaries)
    try:
        wide = data.decode("utf-16le", errors="ignore")
        wide_strings = re.findall(r"[ -~]{%d,}" % min_len, wide)
    except Exception:
        wide_strings = []

    return list(dict.fromkeys(ascii_strings + wide_strings))  # dedupe, keep order


def scan_indicators(strings_list):
    """Scan extracted strings for suspicious content. Returns a dict of findings."""
    joined = "\n".join(strings_list)
    blob = joined.encode(errors="ignore")

    urls = sorted(set(m.decode() for m in URL_RE.findall(blob)))
    ips = sorted(set(m.decode() for m in IP_RE.findall(blob)))
    emails = sorted(set(m.decode() for m in EMAIL_RE.findall(blob)))

    found_apis = sorted({api for api in SUSPICIOUS_APIS if api in joined})
    found_keywords = sorted({kw for kw in SUSPICIOUS_KEYWORDS if kw.lower() in joined.lower()})
    suspicious_urls = [u for u in urls if u.lower().endswith(SUSPICIOUS_TLDS) or
                        any(tld in u.lower() for tld in SUSPICIOUS_TLDS)]

    return {
        "urls": urls[:50],
        "ips": ips[:50],
        "emails": emails[:20],
        "suspicious_tld_urls": suspicious_urls[:20],
        "suspicious_api_calls": found_apis,
        "suspicious_keywords": found_keywords,
    }
