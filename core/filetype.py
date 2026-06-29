"""File type identification via magic bytes (libmagic) with a manual
fallback signature table, plus a simple category classifier used to decide
which specialized analyzer to run."""
import os

try:
    import magic
    _HAS_MAGIC = True
except Exception:
    _HAS_MAGIC = False

# (offset, signature_bytes, label)
SIGNATURES = [
    (0, b"MZ", "Windows PE (EXE/DLL)"),
    (0, b"\x7fELF", "Linux ELF binary"),
    (0, b"PK\x03\x04", "ZIP-based archive (could be APK/JAR/DOCX/XLSX/etc.)"),
    (0, b"%PDF", "PDF document"),
    (0, b"\xca\xfe\xba\xbe", "Java class / Mach-O fat binary"),
    (0, b"\xfe\xed\xfa", "Mach-O binary"),
    (0, b"\x89PNG", "PNG image"),
    (0, b"\xff\xd8\xff", "JPEG image"),
    (0, b"GIF8", "GIF image"),
    (0, b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (0, b"Rar!\x1a\x07", "RAR archive"),
    (0, b"\x1f\x8b", "GZIP archive"),
    (0, b"#!", "Shell script (shebang)"),
]


def detect_filetype(filepath):
    """Returns (mime_type_str, friendly_label)."""
    with open(filepath, "rb") as f:
        header = f.read(64)

    mime = None
    if _HAS_MAGIC:
        try:
            mime = magic.from_file(filepath, mime=True)
        except Exception:
            mime = None

    label = "Unknown binary data"
    for offset, sig, name in SIGNATURES:
        if header[offset:offset + len(sig)] == sig:
            label = name
            break
    else:
        # try to detect plaintext/script
        try:
            sample = header.decode("utf-8")
            if sample.isprintable() or "\n" in sample:
                label = "Text / script file"
        except UnicodeDecodeError:
            pass

    if mime is None:
        mime = "application/octet-stream"

    return mime, label


def classify_category(filepath, mime, label):
    """Map detected type to an analyzer category."""
    ext = os.path.splitext(filepath)[1].lower()

    if "PE" in label or mime in ("application/x-dosexec",):
        return "pe"
    if "ELF" in label:
        return "elf"
    if mime == "application/pdf" or label == "PDF document":
        return "pdf"
    if label.startswith("ZIP-based") or mime in (
        "application/zip", "application/java-archive",
        "application/vnd.android.package-archive",
    ):
        if ext == ".apk":
            return "apk"
        if ext in (".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"):
            return "office"
        if ext == ".jar":
            return "jar_generic"
        return "zip_generic"
    if ext in (".js", ".vbs", ".ps1", ".bat", ".sh", ".py") or label.startswith("Text"):
        return "script"
    return "generic"
