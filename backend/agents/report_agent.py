from datetime import datetime


def generate_security_report(filename, findings, analysis, validation=None):

    report = {
        "project": "SecureCode AI",
        "report_title": "Python Code Security Audit Report",
        "filename": filename,
        "generated_at": datetime.now().astimezone().isoformat(),
        "summary": {
            "total_findings": len(findings),
            "errors": 0,
            "warnings": 0,
            "info": 0
        },
        "findings": [],
        "ai_analysis": analysis,
        "patch_validation": validation or {
            "status": "NOT_RUN",
            "message": "Patch validation has not been performed."
        }
    }

    for finding in findings:

        severity = finding.get(
            "extra", {}
        ).get("severity", "INFO").upper()

        if severity == "ERROR":
            report["summary"]["errors"] += 1
        elif severity == "WARNING":
            report["summary"]["warnings"] += 1
        else:
            report["summary"]["info"] += 1

        report["findings"].append({
            "check_id": finding.get("check_id", "Unknown"),
            "severity": severity,
            "line": finding.get("start", {}).get("line"),
            "description": finding.get("extra", {}).get(
                "message", "No description available."
            )
        })

    return report