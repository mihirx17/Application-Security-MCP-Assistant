def get_fix(vuln_type: str) -> str:
    fixes = {
        "SQL Injection": "Use parameterized queries or ORM methods. Never concatenate user input.",
        "XSS": "Escape output, use CSP headers, and validate user input.",
        "Path Traversal": "Normalize paths and restrict file access using allowlists.",
        "Broken Authentication": "Implement strong authentication, MFA, and secure session handling."
    }

    return fixes.get(vuln_type, "Follow secure coding best practices.")
