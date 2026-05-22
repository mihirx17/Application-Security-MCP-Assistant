import os
import requests
from collections import Counter
from fastmcp import FastMCP
from dotenv import load_dotenv

load_dotenv()

SONAR_URL = "http://localhost:9000"
SONAR_PROJECT_KEY = "vulnerable-code-examples"
SONAR_TOKEN = "sqa_38847ac0c4eecbe5e13ad6af7e7f4d5d86c13d0f"

mcp = FastMCP("Live SonarQube MCP Server")


@mcp.tool()
def fetch_sonar_report() -> dict:
    """
    Fetch latest SonarQube issues LIVE
    """
    url = f"{SONAR_URL}/api/issues/search"
    params = {
        "projectKeys": SONAR_PROJECT_KEY,
        "ps": 500
    }

    response = requests.get(
        url,
        params=params,
        auth=(SONAR_TOKEN, "")
    )

    if response.status_code != 200:
        return {
            "error": "Unable to fetch SonarQube data",
            "status": response.status_code,
            "details": response.text
        }

    data = response.json()
    issues = data.get("issues", [])

    severity_summary = Counter(issue["severity"] for issue in issues)

    simplified = [
        {
            "severity": issue["severity"],
            "rule": issue["rule"],
            "file": issue["component"],
            "line": issue.get("line"),
            "message": issue["message"]
        }
        for issue in issues
    ]

    return {
        "source": "sonarqube-live",
        "project": SONAR_PROJECT_KEY,
        "total_issues": len(issues),
        "by_severity": dict(severity_summary),
        "issues": simplified
    }


if __name__ == "__main__":
    mcp.run()
