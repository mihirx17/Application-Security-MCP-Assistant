OWASP_MAP = {
    "CWE-79": "A03: Injection",
    "CWE-89": "A03: Injection",
    "CWE-22": "A01: Broken Access Control",
    "CWE-502": "A08: Software and Data Integrity Failures",
    "CWE-287": "A07: Identification and Authentication Failures"
}

def map_to_owasp(cwe_id: str) -> str:
    return OWASP_MAP.get(cwe_id, "Unknown / Needs Review")
