const BACKEND_URL = "http://localhost:3000";

const recentListEl = document.getElementById("recent-incidents-list");
const summaryEl = document.getElementById("incident-summary");
const riskStatusCardEl = document.getElementById("risk-status-card");
const riskStatusTextEl = document.getElementById("risk-status-text");
const refreshButtonEl = document.getElementById("refresh-button");

let selectedIncidentId = null;

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function getRiskClass(riskLevel) {
  const level = String(riskLevel || "low").toLowerCase();

  if (level === "high") return "high";
  if (level === "medium") return "medium";

  return "low";
}

function setRiskStatus(incident) {
  const riskClass = getRiskClass(incident.riskLevel);

  riskStatusCardEl.className = `card risk-status risk-${riskClass}`;

  riskStatusTextEl.innerHTML = `
    <span class="badge badge-${riskClass}">
      ${escapeHtml(incident.riskLevel)}
    </span>
    <p>
      Latest incident score: <strong>${escapeHtml(incident.riskScore)}</strong>
    </p>
  `;
}

function setNoIncidentRiskStatus() {
  riskStatusCardEl.className = "card risk-status";
  riskStatusTextEl.textContent =
    "No incidents have been recorded in the backend yet.";
}

function renderIncidentList(incidents) {
  recentListEl.innerHTML = "";

  if (!incidents.length) {
    recentListEl.innerHTML = `
      <li class="empty-state">No incidents yet.</li>
    `;

    setNoIncidentRiskStatus();
    return;
  }

  setRiskStatus(incidents[0]);

  for (const incident of incidents) {
    const riskClass = getRiskClass(incident.riskLevel);

    const li = document.createElement("li");
    li.className = "incident-item";

    if (incident.incidentId === selectedIncidentId) {
      li.classList.add("selected");
    }

    li.innerHTML = `
      <span class="badge badge-${riskClass}">
        ${escapeHtml(incident.riskLevel)}
      </span>

      <div class="incident-meta">
        Score: ${escapeHtml(incident.riskScore)} ·
        Events: ${escapeHtml(incident.eventCount)} ·
        Domains: ${escapeHtml(incident.domainCount)}
      </div>

      <div class="incident-id">
        ${escapeHtml(incident.incidentId)}
      </div>
    `;

    li.addEventListener("click", () => {
      selectedIncidentId = incident.incidentId;

      renderIncidentList(incidents);
      loadIncidentDetails(incident.incidentId);
    });

    recentListEl.appendChild(li);
  }
}

async function loadRecentIncidents() {
  try {
    const response = await fetch(
      `${BACKEND_URL}/api/incidents/recent?limit=5`
    );

    if (!response.ok) {
      throw new Error(`Backend returned ${response.status}`);
    }

    const incidents = await response.json();

    renderIncidentList(incidents);
  } catch (error) {
    recentListEl.innerHTML = `
      <li class="error">
        Could not load incidents: ${escapeHtml(error.message)}
      </li>
    `;

    riskStatusCardEl.className = "card risk-status";
    riskStatusTextEl.innerHTML = `
      <span class="error">
        Backend connection unavailable.
      </span>
    `;
  }
}

async function loadIncidentDetails(incidentId) {
  summaryEl.innerHTML = `
    <p class="loading">
      Loading incident summary and security guidance...
    </p>
  `;

  try {
    const [summaryResponse, explanationResponse] = await Promise.all([
      fetch(`${BACKEND_URL}/api/incidents/${incidentId}/summary`),
      fetch(`${BACKEND_URL}/api/incidents/${incidentId}/explanation`)
    ]);

    if (!summaryResponse.ok) {
      throw new Error(
        `Could not load incident summary: ${summaryResponse.status}`
      );
    }

    if (!explanationResponse.ok) {
      throw new Error(
        `Could not load RAG explanation: ${explanationResponse.status}`
      );
    }

    const summary = await summaryResponse.json();
    const explanationData = await explanationResponse.json();

    const riskClass = getRiskClass(summary.riskLevel);

    const signalsHtml = (summary.observedSignals || []).length
      ? summary.observedSignals
          .map((signal) => `<li>${escapeHtml(signal)}</li>`)
          .join("")
      : "<li>No specific risk signals were recorded.</li>";

    const timelineHtml = (summary.timeline || []).length
      ? summary.timeline
          .map(
            (item) =>
              `<li>${escapeHtml(item.at)} — ${escapeHtml(item.label)}</li>`
          )
          .join("")
      : "<li>No timeline events were available.</li>";

    const limitationsHtml = (summary.limitations || []).length
      ? summary.limitations
          .map((limitation) => `<li>${escapeHtml(limitation)}</li>`)
          .join("")
      : "<li>This is a risk indicator, not proof of compromise.</li>";

    summaryEl.innerHTML = `
      <h3>${escapeHtml(summary.title || "Incident summary")}</h3>

      <p>
        <span class="badge badge-${riskClass}">
          ${escapeHtml(summary.riskLevel)}
        </span>
      </p>

      <p>
        <strong>Risk score:</strong>
        ${escapeHtml(summary.riskScore)}
      </p>

      <p>
        <strong>Incident ID:</strong><br />
        ${escapeHtml(summary.incidentId)}
      </p>

      <h4>Observed signals</h4>
      <ul>${signalsHtml}</ul>

      <h4>Incident timeline</h4>
      <ul>${timelineHtml}</ul>

      <h4>Possible risk and recommended actions</h4>
      <div class="explanation">
        ${escapeHtml(
          explanationData.explanation ||
          "No explanation was returned by the RAG service."
        )}
      </div>

      <div class="limitation">
        <strong>Important:</strong>
        This is a risk indicator, not confirmation of compromise.
      </div>

      
    `;
  } catch (error) {
    summaryEl.innerHTML = `
      <p class="error">
        Could not load incident details: ${escapeHtml(error.message)}
      </p>
      <p class="empty-state">
        Ensure that the backend is running on port 3000 and the RAG API is
        running on port 5001.
      </p>
    `;
  }
}

refreshButtonEl.addEventListener("click", async () => {
  await loadRecentIncidents();

  if (selectedIncidentId) {
    await loadIncidentDetails(selectedIncidentId);
  }
});

loadRecentIncidents();

setInterval(() => {
  loadRecentIncidents();
}, 5000);