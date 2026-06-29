"""Static analysis for Windows PE files (EXE/DLL) using pefile."""
from core.entropy import shannon_entropy, entropy_verdict

SENSITIVE_IMPORT_HINTS = [
    "VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread", "SetWindowsHookEx",
    "GetProcAddress", "LoadLibrary", "RegSetValue", "RegCreateKey", "ShellExecute",
    "WinExec", "URLDownloadToFile", "InternetOpen", "CryptEncrypt", "NtUnmapViewOfSection",
    "IsDebuggerPresent", "CreateProcess", "AdjustTokenPrivileges",
]


def analyze_pe(filepath):
    try:
        import pefile
    except ImportError:
        return {"error": "pefile not installed"}, {}

    result = {}
    findings = {}

    try:
        pe = pefile.PE(filepath, fast_load=True)
        pe.parse_data_directories()
    except Exception as e:
        return {"error": f"Failed to parse PE: {e}"}, {}

    result["machine"] = hex(pe.FILE_HEADER.Machine)
    result["is_dll"] = pe.is_dll()
    result["is_exe"] = pe.is_exe()
    result["is_driver"] = pe.is_driver()
    result["timestamp"] = pe.FILE_HEADER.TimeDateStamp
    result["entry_point"] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    result["subsystem"] = pe.OPTIONAL_HEADER.Subsystem

    # Sections + entropy per section (packing detection)
    sections = []
    max_section_entropy = 0.0
    for sec in pe.sections:
        try:
            name = sec.Name.decode(errors="ignore").strip("\x00")
        except Exception:
            name = "?"
        data = sec.get_data()
        ent = shannon_entropy(data)
        max_section_entropy = max(max_section_entropy, ent)
        sections.append({
            "name": name,
            "virtual_size": sec.Misc_VirtualSize,
            "raw_size": sec.SizeOfRawData,
            "entropy": ent,
            "entropy_verdict": entropy_verdict(ent),
        })
    result["sections"] = sections

    if max_section_entropy >= 7.2:
        findings["packed_pe"] = True

    # File size for the "small + high entropy = dropper" heuristic
    import os
    size = os.path.getsize(filepath)
    if size < 200_000 and max_section_entropy >= 7.4:
        findings["small_pe_high_entropy"] = True

    # Imports
    imported = []
    suspicious_imports = []
    try:
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll = entry.dll.decode(errors="ignore")
            for imp in entry.imports:
                if imp.name:
                    fname = imp.name.decode(errors="ignore")
                    imported.append(f"{dll}!{fname}")
                    if any(h in fname for h in SENSITIVE_IMPORT_HINTS):
                        suspicious_imports.append(fname)
    except Exception:
        pass

    result["import_count"] = len(imported)
    result["sample_imports"] = imported[:30]
    result["suspicious_imports"] = sorted(set(suspicious_imports))
    if suspicious_imports:
        findings["suspicious_imports"] = ", ".join(sorted(set(suspicious_imports))[:8])

    # Signature check (very rough: look for security directory entry)
    try:
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        signed = sec_dir.VirtualAddress != 0
    except Exception:
        signed = False
    result["digitally_signed"] = signed
    if not signed:
        findings["no_signature_pe"] = True

    return result, findings
