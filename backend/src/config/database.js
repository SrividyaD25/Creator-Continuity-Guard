const Database = require("better-sqlite3");
const path = require("path");

const DB_PATH = path.join(__dirname, "../../data/app.db");

const db = new Database(DB_PATH);

// Enable foreign keys
db.pragma("foreign_keys = ON");

// Create events table
db.exec(`
  CREATE TABLE IF NOT EXISTS events (
    eventId TEXT PRIMARY KEY,
    sessionId TEXT NOT NULL,
    tabId INTEGER,
    observedAt TEXT NOT NULL,
    receivedAt TEXT NOT NULL,
    type TEXT NOT NULL,
    source TEXT NOT NULL,
    url TEXT,
    origin TEXT,
    path TEXT,
    domain TEXT,
    previousUrl TEXT,
    previousDomain TEXT,
    currentDomain TEXT,
    domainChanged INTEGER,
    isRedirect INTEGER,
    transitionType TEXT,
    title TEXT,
    hasPasswordField INTEGER,
    hasEmailField INTEGER,
    hasLoginKeyword INTEGER,
    hasOAuthKeyword INTEGER,
    hasRecoveryKeyword INTEGER,
    hasSecurityAlertKeyword INTEGER,
    hasVerifyAccountKeyword INTEGER,
    isPossibleRecoveryPage INTEGER,
    workflowCategory TEXT,
    platformCategory TEXT,
    downloadId INTEGER,
    filename TEXT,
    mime TEXT,
    fileSize INTEGER,
    danger TEXT,
    downloadState TEXT,
    error TEXT,
    riskScore REAL,
    riskLevel TEXT,
    payload TEXT NOT NULL
  )
`);

// Create incidents table
// db.exec(`
//   CREATE TABLE IF NOT EXISTS incidents (
//     incidentId TEXT PRIMARY KEY,
//     sessionId TEXT NOT NULL,
//     startTime TEXT NOT NULL,
//     endTime TEXT NOT NULL,
//     domains TEXT NOT NULL,
//     workflowCategories TEXT NOT NULL,
//     riskFlags TEXT NOT NULL,
//     riskScore REAL NOT NULL,
//     riskLevel TEXT NOT NULL,
//     status TEXT NOT NULL
//   )
// `);
// Create incidents table
db.exec(`
  CREATE TABLE IF NOT EXISTS incidents (
    incidentId TEXT PRIMARY KEY,
    sessionId TEXT NOT NULL,
    tabId INTEGER,
    startTime TEXT NOT NULL,
    endTime TEXT NOT NULL,
    domains TEXT NOT NULL,
    workflowCategories TEXT NOT NULL,
    riskFlags TEXT NOT NULL,
    riskScore REAL NOT NULL,
    riskLevel TEXT NOT NULL,
    status TEXT NOT NULL
  )
`);

// Create incident_events join table
db.exec(`
  CREATE TABLE IF NOT EXISTS incident_events (
    incidentId TEXT NOT NULL,
    eventId TEXT NOT NULL,
    PRIMARY KEY (incidentId, eventId),
    FOREIGN KEY (incidentId) REFERENCES incidents(incidentId) ON DELETE CASCADE,
    FOREIGN KEY (eventId) REFERENCES events(eventId) ON DELETE CASCADE
  )
`);

module.exports = db;