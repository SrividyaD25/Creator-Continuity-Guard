const { redactUrl, safeDomain, safeOrigin, safePath } = require("./utils/redact-url");
const validateEvent = require("./middleware/validate-event.middleware");
const db = require("./config/database");
const {
  buildGraph,
  getIncidentSubgraph,
  findSuspiciousChains,
} = require("./graph/graphbuilder");
const {
  explainIncidentWithRag,
} = require("./services/rag_client");

// Optional: sample incidents fallback
const fs = require("fs");
const path = require("path");
const SAMPLE_INCIDENTS_PATH = path.join(__dirname, "../../shared/sample-incidents.json");

const express = require("express");
const cors = require("cors");

const app = express();
const PORT = process.env.PORT || 3000;

const events = [];

// Enable CORS for the extension and local testing
app.use(
  cors({
    origin: [
      "chrome-extension://jfdddbleikoppcpbmpakmehemlpbcjgl",
      "http://localhost:3000",
      "http://127.0.0.1:3000",
    ],
    methods: ["GET", "POST", "PATCH"],
    allowedHeaders: ["Content-Type"],
  })
);

// Basic middleware
app.use(express.json({ limit: "256kb" }));

function isHighIntentWorkflow(workflowCategory) {
  if (!workflowCategory) return false;
  const highIntent = [
    "authentication",
    "oauth_authorization",
    "account_recovery",
  ];
  return highIntent.includes(workflowCategory);
}

const incidents = [];

const incidentRows = db
  .prepare("SELECT * FROM incidents ORDER BY startTime")
  .all();

for (const row of incidentRows) {
  const eventRows = db
    .prepare("SELECT eventId FROM incident_events WHERE incidentId = ?")
    .all(row.incidentId);

  incidents.push({
    incidentId: row.incidentId,
    sessionId: row.sessionId,
    tabId: row.tabId,
    eventIds: eventRows.map((e) => e.eventId),
    startTime: row.startTime,
    endTime: row.endTime,
    domains: JSON.parse(row.domains),
    workflowCategories: JSON.parse(row.workflowCategories),
    riskFlags: JSON.parse(row.riskFlags),
    riskScore: row.riskScore,
    riskLevel: row.riskLevel,
    status: row.status,
  });
}

function findOrCreateIncident(event) {
  const fiveMinutesMs = 5 * 60 * 1000;

  const eventWorkflow = event.workflowCategory || "general_browsing";
  const eventIsHighIntent = isHighIntentWorkflow(eventWorkflow);

  // Try to find an open incident that matches:
  // - same sessionId
  // - same tabId (if present)
  // - similar workflow intent
  const incident = incidents.find((inc) => {
    if (inc.sessionId !== event.sessionId) return false;
    if (inc.status !== "open") return false;

    // If event has a tabId, match only incidents with same tabId
    if (event.tabId != null && inc.tabId != null && inc.tabId !== event.tabId) {
      return false;
    }

    // Compare workflow intent
    const incWorkflow = (inc.workflowCategories[0] || "general_browsing");
    const incIsHighIntent = isHighIntentWorkflow(incWorkflow);

    if (eventIsHighIntent !== incIsHighIntent) {
      return false;
    }

    // Time gap check
    const lastEventId = inc.eventIds[inc.eventIds.length - 1];
    const lastEvent = events.find((e) => e.eventId === lastEventId);
    if (!lastEvent) return false;

    const lastTime = new Date(lastEvent.observedAt).getTime();
    const eventTime = new Date(event.observedAt).getTime();

    return eventTime - lastTime <= fiveMinutesMs;
  });

  if (incident) {
    return incident;
  }

  // Create new incident
  const newIncident = {
    incidentId: `incident-${Date.now()}`,
    sessionId: event.sessionId,
    tabId: event.tabId || null,
    eventIds: [],
    startTime: event.observedAt,
    endTime: event.observedAt,
    domains: [],
    workflowCategories: [],
    riskFlags: [],
    riskScore: 0,
    riskLevel: "low",
    status: "open",
  };

  // Insert into SQLite
  const incStmt = db.prepare(`
    INSERT INTO incidents (
      incidentId, sessionId, startTime, endTime,
      domains, workflowCategories, riskFlags,
      riskScore, riskLevel, status
    ) VALUES (
      @incidentId, @sessionId, @startTime, @endTime,
      @domains, @workflowCategories, @riskFlags,
      @riskScore, @riskLevel, @status
    )
  `);

  incStmt.run({
    incidentId: newIncident.incidentId,
    sessionId: newIncident.sessionId,
    startTime: newIncident.startTime,
    endTime: newIncident.endTime,
    domains: JSON.stringify(newIncident.domains),
    workflowCategories: JSON.stringify(newIncident.workflowCategories),
    riskFlags: JSON.stringify(newIncident.riskFlags),
    riskScore: newIncident.riskScore,
    riskLevel: newIncident.riskLevel,
    status: newIncident.status,
  });

  incidents.push(newIncident);
  return newIncident;
}

function updateIncident(incident, event) {
  // Link event to incident in SQLite
  const linkStmt = db.prepare(`
    INSERT OR IGNORE INTO incident_events (incidentId, eventId)
    VALUES (@incidentId, @eventId)
  `);

  linkStmt.run({
    incidentId: incident.incidentId,
    eventId: event.eventId,
  });

  // Update in-memory incident
  if (!incident.eventIds.includes(event.eventId)) {
    incident.eventIds.push(event.eventId);
  }

  incident.endTime = event.observedAt;

  if (event.domain && !incident.domains.includes(event.domain)) {
    incident.domains.push(event.domain);
  }

  if (
    event.workflowCategory &&
    !incident.workflowCategories.includes(event.workflowCategory)
  ) {
    incident.workflowCategories.push(event.workflowCategory);
  }

  if (event.riskFlags) {
    for (const flag of event.riskFlags) {
      if (!incident.riskFlags.includes(flag)) {
        incident.riskFlags.push(flag);
      }
    }
  }

  // Very simple risk score for MVP
  let score = 0;

const trustedCreatorDomains = [
  "google.com",
  "youtube.com",
  "instagram.com",
  "tiktok.com",
  "github.com",
  "canva.com"
];

const hasUnfamiliarDomain = incident.domains.some((domain) => {
  if (!domain) return false;

  return !trustedCreatorDomains.some(
    (trustedDomain) =>
      domain === trustedDomain ||
      domain.endsWith(`.${trustedDomain}`)
  );
});

if (hasUnfamiliarDomain) score += 20;

if (incident.riskFlags.includes("password_field")) {
  score += 20;
}

if (incident.riskFlags.includes("email_field")) {
  score += 5;
}

if (incident.riskFlags.includes("login_keyword")) {
  score += 10;
}

if (incident.riskFlags.includes("oauth_keyword")) {
  score += 20;
}

if (incident.riskFlags.includes("security_alert_keyword")) {
  score += 20;
}

if (incident.riskFlags.includes("recovery_keyword")) {
  score += 10;
}

  incident.riskScore = score;
  incident.riskLevel = score >= 50 ? "high" : score >= 20 ? "medium" : "low";

  // Update incident summary in SQLite
  const updateIncStmt = db.prepare(`
    UPDATE incidents
    SET
      endTime = @endTime,
      domains = @domains,
      workflowCategories = @workflowCategories,
      riskFlags = @riskFlags,
      riskScore = @riskScore,
      riskLevel = @riskLevel
    WHERE incidentId = @incidentId
  `);

  updateIncStmt.run({
    incidentId: incident.incidentId,
    endTime: incident.endTime,
    domains: JSON.stringify(incident.domains),
    workflowCategories: JSON.stringify(incident.workflowCategories),
    riskFlags: JSON.stringify(incident.riskFlags),
    riskScore: incident.riskScore,
    riskLevel: incident.riskLevel,
  });
}

// Health endpoint
app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    service: "creator-continuity-guard-backend",
    timestamp: new Date().toISOString(),
  });
});

// Events endpoint
app.post("/api/events", validateEvent, (req, res) => {
  let event = req.body;

  // Redact and normalize URL fields
  if (event.url) {
    event.url = redactUrl(event.url);
    event.domain = safeDomain(event.url);
    event.origin = safeOrigin(event.url);
    event.path = safePath(event.url);
  }

  if (event.previousUrl) {
    event.previousUrl = redactUrl(event.previousUrl);
    event.previousDomain = safeDomain(event.previousUrl);
  }

  console.log("Received event:");
  console.log(JSON.stringify(event, null, 2));

  // Duplicate check
  const exists = events.some((e) => e.eventId === event.eventId);
  if (exists) {
    const incident = incidents.find((inc) =>
      inc.eventIds.includes(event.eventId)
    );
    return res.json({
      accepted: true,
      duplicate: true,
      eventId: event.eventId,
      incidentId: incident ? incident.incidentId : null,
    });
  }

  // Store event
 // Store event in SQLite
event.receivedAt = new Date().toISOString();

const stmt = db.prepare(`
  INSERT OR REPLACE INTO events (
    eventId, sessionId, tabId, observedAt, receivedAt,
    type, source, url, origin, path, domain,
    previousUrl, previousDomain, currentDomain,
    domainChanged, isRedirect, transitionType,
    title,
    hasPasswordField, hasEmailField,
    hasLoginKeyword, hasOAuthKeyword,
    hasRecoveryKeyword, hasSecurityAlertKeyword,
    hasVerifyAccountKeyword, isPossibleRecoveryPage,
    workflowCategory, platformCategory,
    downloadId, filename, mime, fileSize,
    danger, downloadState, error,
    riskScore, riskLevel,
    payload
  ) VALUES (
    @eventId, @sessionId, @tabId, @observedAt, @receivedAt,
    @type, @source, @url, @origin, @path, @domain,
    @previousUrl, @previousDomain, @currentDomain,
    @domainChanged, @isRedirect, @transitionType,
    @title,
    @hasPasswordField, @hasEmailField,
    @hasLoginKeyword, @hasOAuthKeyword,
    @hasRecoveryKeyword, @hasSecurityAlertKeyword,
    @hasVerifyAccountKeyword, @isPossibleRecoveryPage,
    @workflowCategory, @platformCategory,
    @downloadId, @filename, @mime, @fileSize,
    @danger, @downloadState, @error,
    @riskScore, @riskLevel,
    @payload
  )
`);

stmt.run({
  eventId: event.eventId,
  sessionId: event.sessionId,
  tabId: event.tabId || null,
  observedAt: event.observedAt,
  receivedAt: event.receivedAt,
  type: event.type,
  source: event.source,
  url: event.url || null,
  origin: event.origin || null,
  path: event.path || null,
  domain: event.domain || null,
  previousUrl: event.previousUrl || null,
  previousDomain: event.previousDomain || null,
  currentDomain: event.currentDomain || null,
  domainChanged: event.domainChanged ? 1 : 0,
  isRedirect: event.isRedirect ? 1 : 0,
  transitionType: event.transitionType || null,
  title: event.title || null,
  hasPasswordField: event.hasPasswordField ? 1 : 0,
  hasEmailField: event.hasEmailField ? 1 : 0,
  hasLoginKeyword: event.hasLoginKeyword ? 1 : 0,
  hasOAuthKeyword: event.hasOAuthKeyword ? 1 : 0,
  hasRecoveryKeyword: event.hasRecoveryKeyword ? 1 : 0,
  hasSecurityAlertKeyword: event.hasSecurityAlertKeyword ? 1 : 0,
  hasVerifyAccountKeyword: event.hasVerifyAccountKeyword ? 1 : 0,
  isPossibleRecoveryPage: event.isPossibleRecoveryPage ? 1 : 0,
  workflowCategory: event.workflowCategory || null,
  platformCategory: event.platformCategory || null,
  downloadId: event.downloadId || null,
  filename: event.filename || null,
  mime: event.mime || null,
  fileSize: event.fileSize || null,
  danger: event.danger || null,
  downloadState: event.downloadState || null,
  error: event.error || null,
  riskScore: event.riskScore || 0,
  riskLevel: event.riskLevel || "low",
  payload: JSON.stringify(event),
});

  // Group into incident
  const incident = findOrCreateIncident(event);
  updateIncident(incident, event);

  res.json({
    accepted: true,
    duplicate: false,
    eventId: event.eventId,
    incidentId: incident.incidentId,
    incidentRiskLevel: incident.riskLevel,
    incidentRiskScore: incident.riskScore,
  });
});

// Get all events (for testing)
app.get("/api/events", (req, res) => {
  const rows = db.prepare("SELECT * FROM events ORDER BY observedAt").all();

  const result = rows.map((row) => JSON.parse(row.payload));

  res.json(result);
});

// Get all incidents (for testing)
app.get("/api/incidents", (req, res) => {
  const rows = db.prepare("SELECT * FROM incidents ORDER BY startTime").all();
  const result = rows.map((row) => ({
    incidentId: row.incidentId,
    sessionId: row.sessionId,
    tabId: row.tabId,
    startTime: row.startTime,
    endTime: row.endTime,
    domains: JSON.parse(row.domains),
    workflowCategories: JSON.parse(row.workflowCategories),
    riskFlags: JSON.parse(row.riskFlags),
    riskScore: row.riskScore,
    riskLevel: row.riskLevel,
    status: row.status,
  }));
  res.json(result);
});

// Get incident summary for side panel
app.get("/api/incidents/:incidentId/summary", (req, res) => {
  const { incidentId } = req.params;

  const incidentRow = db
    .prepare("SELECT * FROM incidents WHERE incidentId = ?")
    .get(incidentId);

  if (!incidentRow) {
    return res.status(404).json({
      error: "INCIDENT_NOT_FOUND",
      incidentId,
    });
  }

  const incident = {
    incidentId: incidentRow.incidentId,
    sessionId: incidentRow.sessionId,
    startTime: incidentRow.startTime,
    endTime: incidentRow.endTime,
    domains: JSON.parse(incidentRow.domains),
    workflowCategories: JSON.parse(incidentRow.workflowCategories),
    riskFlags: JSON.parse(incidentRow.riskFlags),
    riskScore: incidentRow.riskScore,
    riskLevel: incidentRow.riskLevel,
    status: incidentRow.status,
  };

  // Get event IDs for this incident
  const eventRows = db
    .prepare(
      "SELECT eventId FROM incident_events WHERE incidentId = ? ORDER BY eventId"
    )
    .all(incidentId);

  const eventIds = eventRows.map((r) => r.eventId);

  // Fetch full events
  const eventList = eventIds
    .map((id) => {
      const row = db
        .prepare("SELECT payload FROM events WHERE eventId = ?")
        .get(id);
      return row ? JSON.parse(row.payload) : null;
    })
    .filter(Boolean);

  const observedSignals = [];
  if (
    incident.domains.some(
      (d) => d.includes("unknown") || d === "newtab" || d === "new-tab-page"
    )
  ) {
    observedSignals.push("Unfamiliar or default domain detected");
  }
  if (incident.riskFlags.includes("password_field")) {
    observedSignals.push("Password field detected");
  }
  if (incident.riskFlags.includes("login_keyword")) {
    observedSignals.push("Login-related wording detected");
  }
  if (incident.riskFlags.includes("oauth_keyword")) {
    observedSignals.push("OAuth/authorization wording detected");
  }
  if (incident.riskFlags.includes("security_alert_keyword")) {
    observedSignals.push("Security-alert wording detected");
  }

  const timeline = eventList
    .sort(
      (a, b) =>
        new Date(a.observedAt).getTime() - new Date(b.observedAt).getTime()
    )
    .slice(0, 5)
    .map((e) => ({
      at: e.observedAt,
      label: `${e.type} on ${e.domain || "unknown"}`,
    }));

  res.json({
    incidentId: incident.incidentId,
    status: incident.status,
    riskLevel: incident.riskLevel,
    riskScore: incident.riskScore,
    title: "Browsing activity summary",
    observedSignals,
    timeline,
    limitations: [
      "This is a risk indicator, not confirmation of compromise.",
    ],
  });
});

// Get RAG explanation for one incident
app.get("/api/incidents/:incidentId/explanation", async (req, res) => {
  const { incidentId } = req.params;

  const incidentRow = db
    .prepare("SELECT * FROM incidents WHERE incidentId = ?")
    .get(incidentId);

  if (!incidentRow) {
    return res.status(404).json({
      error: "INCIDENT_NOT_FOUND",
      incidentId
    });
  }

  const incident = {
    incidentId: incidentRow.incidentId,
    domains: JSON.parse(incidentRow.domains || "[]"),
    workflowCategories: JSON.parse(
      incidentRow.workflowCategories || "[]"
    ),
    riskFlags: JSON.parse(incidentRow.riskFlags || "[]"),
    riskScore: incidentRow.riskScore,
    riskLevel: incidentRow.riskLevel,
    status: incidentRow.status
  };

  incident.summary =
    `Browser activity produced a ${incident.riskLevel} risk incident ` +
    `with ${incident.riskFlags.length} risk signal(s) across ` +
    `${incident.domains.length} domain(s). ` +
    `Observed workflow categories: ` +
    `${incident.workflowCategories.join(", ") || "general browsing"}.`;

  try {
    const ragResult = await explainIncidentWithRag(incident);

    return res.json({
      incidentId: incident.incidentId,
      riskLevel: incident.riskLevel,
      riskScore: incident.riskScore,
      explanation: ragResult.explanation
    });
  } catch (error) {
    console.error("RAG explanation request failed:", error.message);

    return res.status(502).json({
      error: "RAG_SERVICE_UNAVAILABLE",
      message: "The incident exists, but its explanation could not be generated."
    });
  }
});

// Get recent incidents
app.get("/api/incidents/recent", (req, res) => {
  const limit = Math.min(parseInt(req.query.limit) || 5, 20);

  // Get last N incidents by startTime
  const rows = db
    .prepare(
      `
      SELECT * FROM incidents
      ORDER BY startTime DESC
      LIMIT ?
      `
    )
    .all(limit);

  const result = rows.map((row) => {
    const eventCount = db
      .prepare(
        "SELECT COUNT(*) AS count FROM incident_events WHERE incidentId = ?"
      )
      .get(row.incidentId).count;

    const domains = JSON.parse(row.domains);

    return {
      incidentId: row.incidentId,
      sessionId: row.sessionId,
      tabId: row.tabId,
      startTime: row.startTime,
      endTime: row.endTime,
      riskLevel: row.riskLevel,
      riskScore: row.riskScore,
      status: row.status,
      domainCount: domains.length,
      eventCount,
    };
  });

  res.json(result);
});

// GET /api/graph
// Returns full graph built from all incidents in the DB
app.get("/api/graph", async (req, res) => {
  try {
    const incidents = await db
      .prepare("SELECT * FROM incidents ORDER BY startTime ASC")
      .all();

    const graph = buildGraph(incidents || []);
    return res.json(graph);
  } catch (err) {
    console.error("/api/graph error:", err);
    return res.status(500).json({ error: "Failed to build graph from incidents" });
  }
});

// GET /api/graph/incident/:incidentId
// Returns subgraph for a specific incident
app.get("/api/graph/incident/:incidentId", async (req, res) => {
  try {
    const { incidentId } = req.params;
    const incidents = await db
      .prepare("SELECT * FROM incidents ORDER BY startTime ASC")
      .all();

    const fullGraph = buildGraph(incidents || []);
    const subgraph = getIncidentSubgraph(incidentId, fullGraph);

    if (!subgraph.nodes || subgraph.nodes.length === 0) {
      return res.status(404).json({ error: "Incident not found in graph" });
    }

    return res.json(subgraph);
  } catch (err) {
    console.error("/api/graph/incident/:id error:", err);
    return res.status(500).json({ error: "Failed to build incident subgraph" });
  }
});

// GET /api/graph/suspicious
// Returns detected suspicious chains
app.get("/api/graph/suspicious", async (req, res) => {
  try {
    const incidents = await db
      .prepare("SELECT * FROM incidents ORDER BY startTime ASC")
      .all();

    const chains = findSuspiciousChains(incidents || []);
    return res.json(chains);
  } catch (err) {
    console.error("/api/graph/suspicious error:", err);
    return res.status(500).json({ error: "Failed to find suspicious chains" });
  }
});

// Start server
app.listen(PORT, () => {
  console.log(`Backend running on http://localhost:${PORT}`);
});