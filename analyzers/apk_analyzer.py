"""Static analysis for Android APK files (which are ZIP archives).
Avoids heavy deps like androguard: extracts the binary AndroidManifest.xml
and pulls permission/component strings directly out of its string pool,
and scans classes.dex for suspicious API usage strings."""
import zipfile
import re
from core.strings_scan import extract_strings_from_bytes

DANGEROUS_PERMISSIONS = [
    "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "WRITE_CONTACTS",
    "READ_CALL_LOG", "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS", "RECORD_AUDIO",
    "CAMERA", "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
    "READ_PHONE_STATE", "CALL_PHONE", "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE",
    "BIND_DEVICE_ADMIN", "WRITE_EXTERNAL_STORAGE", "READ_EXTERNAL_STORAGE",
    "INSTALL_PACKAGES", "DELETE_PACKAGES", "RECEIVE_BOOT_COMPLETED",
]

SUSPICIOUS_DEX_API_HINTS = [
    "DexClassLoader", "Runtime.exec", "getRuntime", "Ljava/lang/reflect",
    "loadLibrary", "Cipher", "TelephonyManager", "SmsManager", "sendTextMessage",
    "HttpURLConnection", "Ljava/net/Socket", "base64", "PackageInstaller",
    "AccessibilityService", "DeviceAdminReceiver", "su\x00", "/system/bin/su",
]

PERM_RE = re.compile(r"android\.permission\.[A-Z_]+")


def analyze_apk(filepath):
    result = {}
    findings = {}

    try:
        zf = zipfile.ZipFile(filepath)
    except Exception as e:
        return {"error": f"Not a valid zip/APK: {e}"}, {}

    names = zf.namelist()
    result["entry_count"] = len(names)
    result["has_classes_dex"] = "classes.dex" in names
    result["has_manifest"] = "AndroidManifest.xml" in names
    result["native_libs"] = sorted({n.split("/")[1] for n in names if n.startswith("lib/") and len(n.split("/")) > 1})
    result["asset_count"] = sum(1 for n in names if n.startswith("assets/"))

    # Permissions via raw manifest string-pool scrape
    permissions = set()
    if "AndroidManifest.xml" in names:
        try:
            manifest_bytes = zf.read("AndroidManifest.xml")
            wide_text = manifest_bytes.decode("utf-16le", errors="ignore")
            permissions.update(PERM_RE.findall(wide_text))
            ascii_text = manifest_bytes.decode("latin-1", errors="ignore")
            permissions.update(PERM_RE.findall(ascii_text))
        except Exception:
            pass

    result["permissions"] = sorted(permissions)
    dangerous_found = sorted({p for p in permissions if any(d in p for d in DANGEROUS_PERMISSIONS)})
    result["dangerous_permissions"] = dangerous_found
    if dangerous_found:
        findings["dangerous_permissions"] = ", ".join([p.split(".")[-1] for p in dangerous_found[:10]])

    # Scan classes.dex for suspicious API usage strings
    suspicious_dex_hits = []
    if "classes.dex" in names:
        try:
            dex_bytes = zf.read("classes.dex")
            dex_strings = extract_strings_from_bytes(dex_bytes[:1_500_000])
            joined = "\n".join(dex_strings)
            suspicious_dex_hits = sorted({h for h in SUSPICIOUS_DEX_API_HINTS if h in joined})
        except Exception:
            pass
    result["suspicious_dex_api_hits"] = suspicious_dex_hits
    if suspicious_dex_hits:
        findings["suspicious_keywords"] = ", ".join(suspicious_dex_hits[:8])

    # Multi-dex / odd structure
    dex_count = sum(1 for n in names if n.endswith(".dex"))
    result["dex_file_count"] = dex_count

    # Look for double extensions in any contained filenames (sideloaded payload trick)
    for n in names:
        if re.search(r"\.(txt|jpg|png|gif)\.(apk|dex|sh|exe)$", n, re.IGNORECASE):
            findings["double_extension"] = n
            break

    zf.close()
    return result, findings
