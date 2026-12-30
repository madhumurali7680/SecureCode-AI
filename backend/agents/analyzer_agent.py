import ollama
import json


def analyze_findings(findings):
    if not findings:
        return []

    prompt = f"""
You are an expert application security analyst.

Analyze these Python security findings:
{json.dumps(findings, indent=2)}

For each finding, return:
- check_id
- severity
- risk_level (HIGH, MEDIUM, or LOW)
- description
- security_impact
- recommendation

Return ONLY a valid JSON array. Do not include Markdown.
"""

    try:
        print("Agent 2: Calling local Llama AI...")

        response = ollama.chat(
            model="llama3.2:3b",
            messages=[
                {"role": "user", "content": prompt}
            ],
            format="json"
        )

        print("Agent 2: Llama response received!")

        result = json.loads(response["message"]["content"])

        if isinstance(result, dict):
            if "findings" in result:
                result = result["findings"]
            elif "results" in result:
                result = result["results"]
            elif "result" in result:
                result = result["result"]
            else:
                result = [result]

        while (
            isinstance(result, list)
            and len(result) == 1
            and isinstance(result[0], dict)
            and (
                "results" in result[0]
                or "result" in result[0]
                or "findings" in result[0]
            )
        ):
            result = (
                result[0].get("results")
                or result[0].get("result")
                or result[0].get("findings")
            )

        return result

    except Exception as error:
        print("AI analysis error:", error)

        return [
            {
                "check_id": finding.get("check_id", "Unknown"),
                "severity": finding.get("extra", {}).get("severity", "INFO"),
                "risk_level": "MEDIUM",
                "description": finding.get("extra", {}).get(
                    "message", "No description available."
                ),
                "security_impact": "AI analysis was unavailable.",
                "recommendation": "Manually review and fix this security finding."
            }
            for finding in findings
        ]