from agents.scanner_agent import scan_python_code


def validate_patch(patched_code):

    try:
        # Scan the generated patch
        result = scan_python_code(patched_code)

        findings = result.get("findings", [])

        # Check whether the original vulnerability remains
        target_check = (
            "python.lang.security.audit.subprocess-shell-true."
            "subprocess-shell-true"
        )

        remaining_vulnerabilities = [
            finding for finding in findings
            if finding.get("check_id") == target_check
        ]

        if remaining_vulnerabilities:
            return {
                "status": "FAILED",
                "is_valid": False,
                "message": (
                    "The original vulnerability is still present."
                ),
                "remaining_vulnerabilities": len(
                    remaining_vulnerabilities
                ),
                "total_findings": len(findings)
            }

        return {
            "status": "PASSED",
            "is_valid": True,
            "message": (
                "The original vulnerability was not detected "
                "in the patched code."
            ),
            "remaining_vulnerabilities": 0,
            "total_findings": len(findings)
        }

    except RuntimeError as error:
        return {
            "status": "ERROR",
            "is_valid": False,
            "message": str(error),
            "remaining_vulnerabilities": None,
            "total_findings": None
        }