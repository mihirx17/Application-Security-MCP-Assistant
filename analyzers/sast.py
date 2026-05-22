from mappings.owasp import map_to_owasp
from fixes.fix_engine import get_fix

def analyze_sast(report: dict) -> list:
    results = []

    for issue in report.get("issues", []):
        vuln = {
            "tool": "SAST",
            "file": issue.get("file"),
            "line": issue.get("line"),
            "issue": issue.get("title"),
            "severity": issue.get("severity"),
            "cwe": issue.get("cwe"),
            "owasp": map_to_owasp(issue.get("cwe")),
            "fix": get_fix(issue.get("title"))
        }
        results.append(vuln)

    return results
