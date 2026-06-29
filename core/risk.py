"""Aggregates all analyzer findings into a single weighted risk score.
This is a heuristic scorer, not a verdict of certainty -- it highlights
*why* a file looks suspicious so a human can make the final call."""

# (condition_key, points, reason_template)
RULES = [
    ("entropy_high", 15, "File entropy is {value} - suggests packing/encryption/obfuscation"),
    ("suspicious_api_calls", 8, "Suspicious API calls referenced: {value}"),
    ("suspicious_keywords", 6, "Suspicious keywords/commands found: {value}"),
    ("suspicious_tld_urls", 10, "URLs with suspicious TLDs found: {value}"),
    ("many_urls", 4, "Unusually high number of embedded URLs ({value})"),
    ("dangerous_permissions", 12, "Dangerous permissions requested: {value}"),
    ("pdf_javascript", 15, "PDF contains embedded JavaScript"),
    ("pdf_autoaction", 10, "PDF has an automatic action (OpenAction/Launch)"),
    ("office_macros", 15, "Office document contains macros (VBA)"),
    ("packed_pe", 12, "PE sections show signs of packing"),
    ("no_signature_pe", 5, "PE binary is unsigned"),
    ("suspicious_imports", 10, "PE imports unusually sensitive Windows APIs"),
    ("elf_suspicious", 8, "ELF binary references suspicious syscalls/symbols"),
    ("double_extension", 8, "Filename uses a double/disguised extension"),
    ("small_pe_high_entropy", 10, "Small PE with very high entropy (typical of a packed dropper)"),
]


def score_findings(findings: dict):
    """findings: dict of condition_key -> value (truthy / data) collected by analyzers.
    Returns (score, max_reasonable_score, verdict, reasons[])
    """
    score = 0
    reasons = []

    for key, points, template in RULES:
        value = findings.get(key)
        if value:
            score += points
            reasons.append(template.format(value=value))

    if score >= 45:
        verdict = "CRITICAL"
    elif score >= 28:
        verdict = "HIGH"
    elif score >= 14:
        verdict = "MEDIUM"
    elif score > 0:
        verdict = "LOW"
    else:
        verdict = "MINIMAL / NO OBVIOUS INDICATORS"

    return score, verdict, reasons
