import json
import os
import subprocess
import tempfile
import sys


def scan_python_code(source_code):
    """
    Agent 1: Scans Python source code using Semgrep and Bandit.
    Combines findings from both security scanners.
    """

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".py",
            encoding="utf-8",
            delete=False
        ) as temp_file:
            temp_file.write(source_code)
            temp_path = temp_file.name

        # Run Semgrep
        semgrep_result = subprocess.run(
            [
                "semgrep",
                "scan",
                "--config",
                "p/python",
                "--json",
                temp_path
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False
        )

        if not semgrep_result.stdout:
            raise RuntimeError(
                semgrep_result.stderr or "Semgrep did not return a result."
            )

        semgrep_report = json.loads(semgrep_result.stdout)
        semgrep_findings = semgrep_report.get("results", [])

        # Run Bandit
        bandit_result = subprocess.run(
            [
                sys.executable,
                "-m",
                "bandit",
                "-f",
                "json",
                temp_path
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False
        )

        if not bandit_result.stdout:
            raise RuntimeError(
                bandit_result.stderr or "Bandit did not return a result."
            )

        bandit_report = json.loads(bandit_result.stdout)

        # Convert Bandit findings into a common format
        bandit_findings = []

        for item in bandit_report.get("results", []):
            severity = item.get("issue_severity", "LOW").upper()

            if severity == "HIGH":
                normalized_severity = "ERROR"
            elif severity == "MEDIUM":
                normalized_severity = "WARNING"
            else:
                normalized_severity = "INFO"

            bandit_findings.append({
                "check_id": "bandit." + item.get("test_id", "unknown"),
                "path": item.get("filename", temp_path),
                "start": {
                    "line": item.get("line_number")
                },
                "extra": {
                    "severity": normalized_severity,
                    "message": item.get("issue_text", "No description available.")
                },
                "scanner": "Bandit",
                "confidence": item.get("issue_confidence", "UNKNOWN")
            })

        # Combine findings from both scanners
        all_findings = semgrep_findings + bandit_findings

        return {
            "agent": "Scanner Agent",
            "scanners": ["Semgrep", "Bandit"],
            "total_findings": len(all_findings),
            "findings": all_findings
        }

    except subprocess.TimeoutExpired:
        raise RuntimeError("Security scan timed out.")

    except json.JSONDecodeError:
        raise RuntimeError("Could not read security scanner results.")

    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)