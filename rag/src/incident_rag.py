import json
from rag_pipeline import ask_security_rag


def build_incident_query(incident):
    reasons = ", ".join(incident.get("riskReasons", []))
    domains = ", ".join(incident.get("affectedDomains", []))
    hints = ", ".join(incident.get("workflowHints", []))

    return f"""
A browser security system observed the following possible account-security incident.

Severity: {incident.get("severity", "unknown")}
Summary: {incident.get("summary", "No summary available")}
Affected domains: {domains or "Not available"}
Risk reasons: {reasons or "Not available"}
Workflow hints: {hints or "Not available"}

This is not confirmed compromise evidence. Explain what this pattern may mean
for an independent content creator and give safe immediate actions. Focus on
account security, suspicious login pages, and unfamiliar app permissions where relevant.
"""


if __name__ == "__main__":
    sample_incident = {
        "incidentId": "incident_demo_001",
        "severity": "high",
        "summary": "OAuth-related wording and login-like signals were observed on an unfamiliar domain.",
        "affectedDomains": ["demo-sponsor.test"],
        "riskReasons": [
            "Unfamiliar domain",
            "Login keyword detected",
            "Password field detected",
            "OAuth permission keyword detected"
        ],
        "workflowHints": [
            "sponsorship",
            "login",
            "oauth"
        ]
    }

    query = build_incident_query(sample_incident)
    # answer = ask_security_rag(query)

    # print("\nIncident:")
    # print(json.dumps(sample_incident, indent=2))

    # print("\nRAG Explanation:")
    # print(answer)
    result = ask_security_rag(query)

    print("\nRAG Explanation:")
    print(result["answer"])

    print("\nRetrieved sources:")
    for source in result["retrievedSources"]:
        print("-", source)