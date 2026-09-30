const BACKEND_URL = "http://localhost:3000";

const EVENTS_KEY = "ccg_events";
const eventsContainer = document.getElementById("events");
const recentListEl = document.getElementById("recent-incidents-list");
const summaryEl = document.getElementById("incident-summary");

async function loadRecentIncidents() {
  try {
    const res = await fetch(`${BACKEND_URL}/api/incidents/recent?limit=5`);
    if (!res.ok) throw new Error("Failed to load recent incidents");
    const incidents = await res.json();

    recentListEl.innerHTML = "";

    if (incidents.length === 0) {
      recentListEl.innerHTML = "<li>No incidents yet.</li>";
      return;
    }

    for (const inc of incidents) {
      const li = document.createElement("li");
      li.textContent = `${inc.incidentId} — ${inc.riskLevel} (${inc.riskScore}) — ${inc.eventCount} events`;
      li.style.cursor = "pointer";
      li.addEventListener("click", () => loadIncidentSummary(inc.incidentId));
      recentListEl.appendChild(li);
    }
  } catch (err) {
    recentListEl.innerHTML = `<li>Error loading incidents: ${err.message}</li>`;
  }
}

async function loadIncidentSummary(incidentId) {
  summaryEl.textContent = "Loading...";

  try {
    const res = await fetch(
      `${BACKEND_URL}/api/incidents/${incidentId}/summary`
    );
    if (!res.ok) throw new Error("Failed to load incident summary");
    const data = await res.json();

    const signalsHtml = data.observedSignals
      .map((s) => `<li>${s}</li>`)
      .join("");

    const timelineHtml = data.timeline
      .map((t) => `<li>${t.at} — ${t.label}</li>`)
      .join("");

    const limitationsHtml = data.limitations
      .map((l) => `<li>${l}</li>`)
      .join("");

    summaryEl.innerHTML = `
      <h3>${data.title}</h3>
      <p><strong>Incident:</strong> ${data.incidentId}</p>
      <p><strong>Status:</strong> ${data.status}</p>
      <p><strong>Risk level:</strong> ${data.riskLevel}</p>
      <p><strong>Risk score:</strong> ${data.riskScore}</p>

      <h4>Observed signals</h4>
      <ul>${signalsHtml}</ul>

      <h4>Recent timeline (up to 5 events)</h4>
      <ul>${timelineHtml}</ul>

      <h4>Limitations</h4>
      <ul>${limitationsHtml}</ul>
    `;
  } catch (err) {
    summaryEl.textContent = `Error loading summary: ${err.message}`;
  }
}

// Initial load
loadRecentIncidents();

// Auto-refresh every 5 seconds
setInterval(() => {
  loadRecentIncidents();
}, 5000);

/*
async function loadEvents() {
  const data = await chrome.storage.local.get(EVENTS_KEY);
  const events = data[EVENTS_KEY] || [];
  renderEvents(events);
}

function displayList(value) {
  if (!Array.isArray(value) || value.length === 0) {
    return "None";
  }

  return value.join(", ");
}

function formatEventTime(event) {
  const rawTime = event.observedAt ?? event.timestamp;

  if (rawTime === undefined || rawTime === null || rawTime === "") {
    return "Unknown time";
  }

  const date = new Date(rawTime);

  if (Number.isNaN(date.getTime())) {
    return "Unknown time";
  }

  return date.toLocaleString();
}

function renderEvents(events) {
  eventsContainer.innerHTML = "";

  const latestEvents = events.slice(-20).reverse();

  if (latestEvents.length === 0) {
    eventsContainer.innerHTML = "<p>No events collected yet.</p>";
    return;
  }

  latestEvents.forEach((event) => {
    const div = document.createElement("div");
    div.className = "event";

    div.innerHTML = `
      <div class="type ${event.riskLevel || ""}">${event.type}</div>
      <div><strong>Event ID:</strong> ${event.eventId || "Not available"}</div>
      <div><strong>Session ID:</strong> ${event.sessionId || "Not available"}</div>
      <div><strong>URL:</strong> ${event.url || "Not available"}</div>
      <div><strong>Time:</strong> ${formatEventTime(event)}</div>
      <div><strong>Password field:</strong> ${event.hasPasswordField ?? "Not available"}</div>
      <div><strong>Email field:</strong> ${event.hasEmailField ?? "Not available"}</div>
      <div><strong>Login Keyword:</strong> ${event.hasLoginKeyword ?? "Not available"}</div>
      <div><strong>OAuth Keyword:</strong> ${event.hasOAuthKeyword ?? "Not available"}</div>
      <div><strong>Risk flags:</strong> ${displayList(event.riskFlags)}</div>
      <div><strong>Previous Domain:</strong> ${event.previousDomain ?? "Not available"}</div>
      <div><strong>Current Domain:</strong> ${event.currentDomain ?? "Not available"}</div>
      <div><strong>Domain Changed:</strong> ${event.domainChanged ?? "Not available"}</div>

      <div><strong>is Redirect:</strong> ${event.isRedirect ?? "Not available"}</div>
      <div><strong>Redirect Types:</strong> ${displayList(event.redirectTypes)}</div>
      <div><strong>Redirect Chain Id:</strong> ${event.redirectChainId ?? "Not available"}</div>
      <div><strong>Redirect Hop Count:</strong> ${event.redirectHopCount ?? "Not available"}</div>
      <div><strong>Redirect Domains:</strong> ${displayList(event.redirectDomains)}</div>
      <div><strong>Redirect URLS:</strong> ${displayList(event.redirectUrls)}</div>


      <div><strong>Frame ID:</strong> ${event.frameId ?? "Not available"}</div>
      <div><strong>Transition Type:</strong> ${event.transitionType ?? "Not available"}</div>
      <div><strong>Transition Qualifiers:</strong> ${event.transitionQualifiers ?? "Not available"}</div>
      <div><strong>Source:</strong> ${event.source || "Not available"}</div>
      <div><strong>Error:</strong> ${event.error || "None"}</div>
      <div><strong>Risk:</strong> ${event.riskLevel || "not assessed"}</div>
      <div><strong>Score:</strong> ${event.riskScore ?? "not assessed"}</div>
      <div><strong>Reasons:</strong>${displayList(event.riskReasons)}</div>

      <div><strong>Download ID:</strong> ${event.downloadId ?? "Not available"}</div>
      <div><strong>Filename:</strong> ${event.filename || "Not available"}</div>
      <div><strong>MIME type:</strong> ${event.mime || "Not available"}</div>
      <div><strong>File size:</strong> ${event.fileSize ?? "Not available"}</div>
      <div><strong>Download danger:</strong> ${event.danger || "Not available"}</div>
      <div><strong>Download State:</strong> ${event.downloadState || "Not available"}</div>

      <div><strong>Recovery keyword:</strong>${event.hasRecoveryKeyword ?? "Not available"}</div>
      <div><strong>Security alert keyword:</strong>${event.hasSecurityAlertKeyword ?? "Not available"}</div>
      <div><strong>Verification keyword:</strong>${event.hasVerifyAccountKeyword ?? "Not available"}</div>
      <div><strong>Possible recovery page:</strong>${event.isPossibleRecoveryPage ?? "Not available"}</div>
      <div><strong>Workflow:</strong>${event.workflowCategory || "Not available"}</div>
      <div><strong>Platform:</strong>${event.platformCategory || "Not available"}</div>

    `;

    eventsContainer.appendChild(div);
  });
}

chrome.runtime.onMessage.addListener((message) => {
  if (message.type === "NEW_EVENT") {
    loadEvents();
  }
});

loadEvents();
*/