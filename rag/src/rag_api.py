from flask import Flask, jsonify, request

from incident_rag import build_incident_query
from rag_pipeline import ask_security_rag

app = Flask(__name__)


@app.get("/health")
def health():
    return jsonify({
        "ok": True,
        "service": "creator-continuity-rag"
    })


@app.post("/explain-incident")
def explain_incident():
    data = request.get_json(silent=True)

    if not data or not isinstance(data.get("incident"), dict):
        return jsonify({
            "ok": False,
            "error": "Request body must contain an incident object."
        }), 400

    incident = data["incident"]

    required_fields = [
        "incidentId",
        "severity",
        "summary",
        "affectedDomains",
        "riskReasons"
    ]

    missing_fields = [
        field for field in required_fields
        if field not in incident
    ]

    if missing_fields:
        return jsonify({
            "ok": False,
            "error": "Incident is missing required fields.",
            "missingFields": missing_fields
        }), 400

    try:
        query = build_incident_query(incident)
        rag_result = ask_security_rag(query)

        return jsonify({
            "ok": True,
            "incidentId": incident["incidentId"],
            "explanation": rag_result["answer"],
            "retrievedSources": rag_result["retrievedSources"]
        })

    except Exception as error:
        print("RAG API error:", error)

        return jsonify({
            "ok": False,
            "error": "Unable to generate an incident explanation."
        }), 500


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5001,
        debug=True
    )