from mappings.owasp import map_to_owasp
from fixes.fix_engine import get_fix

def analyze_dast(report: dict) -> list:
    results = []

    for alert in report.get("alerts", []):
        vuln = {
            "tool": "DAST",
            "endpoint": alert.get("url"),
            "issue": alert.get("name"),
            "severity": alert.get("risk"),
            "cwe": alert.get("cweid"),
            "owasp": map_to_owasp(alert.get("cweid")),
            "fix": get_fix(alert.get("name"))
        }
        results.append(vuln)

    return results
