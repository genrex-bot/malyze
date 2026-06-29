"""Static analysis for ELF (Linux) binaries using pyelftools."""

SUSPICIOUS_SYMBOLS = [
    "ptrace", "execve", "fork", "setuid", "system", "popen", "dlopen",
    "LD_PRELOAD", "mprotect", "mmap", "socket", "connect", "iptables",
    "/etc/passwd", "/etc/shadow", "crontab",
]


def analyze_elf(filepath):
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError:
        return {"error": "pyelftools not installed"}, {}

    result = {}
    findings = {}

    try:
        with open(filepath, "rb") as f:
            elf = ELFFile(f)
            result["architecture"] = elf.get_machine_arch()
            result["entry_point"] = hex(elf.header["e_entry"])
            result["elf_type"] = elf.header["e_type"]

            symbols = []
            symtab = elf.get_section_by_name(".symtab") or elf.get_section_by_name(".dynsym")
            if symtab:
                for sym in symtab.iter_symbols():
                    if sym.name:
                        symbols.append(sym.name)

            result["symbol_count"] = len(symbols)
            found_suspicious = sorted({s for s in symbols for hint in SUSPICIOUS_SYMBOLS if hint in s})
            result["suspicious_symbols"] = found_suspicious
            if found_suspicious:
                findings["elf_suspicious"] = ", ".join(found_suspicious[:8])

            # Check for statically linked vs dynamic (statically linked + stripped is a common evasion sign)
            result["sections"] = [s.name for s in elf.iter_sections()]
            result["stripped"] = symtab is None

    except Exception as e:
        return {"error": f"Failed to parse ELF: {e}"}, {}

    return result, findings
