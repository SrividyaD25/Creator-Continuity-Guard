const RAG_API_URL = "http://127.0.0.1:5001";

async function explainIncidentWithRag(incident) {
  const safeIncident = {
    incidentId: incident.incidentId,
    severity: incident.riskLevel || "low",
    summary: incident.summary,
    affectedDomains: incident.domains || [],
    riskReasons: incident.riskFlags || [],
    workflowHints: incident.workflowCategories || []
  };

  const response = await fetch(`${RAG_API_URL}/explain-incident`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      incident: safeIncident
    })
  });

  if (!response.ok) {
    const errorText = await response.text();

    throw new Error(
      `RAG API returned ${response.status}: ${errorText}`
    );
  }

  return response.json();
}

module.exports = {
  explainIncidentWithRag
};