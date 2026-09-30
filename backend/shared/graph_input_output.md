# Graph Input/Output Contract (MVP)

This document defines how the graph module aligns with the backend for Creator Continuity Guard.

## 1. Input to the graph builder

The graph builder receives:

- `incidents`: array of Incident objects conforming to `shared/incident-schema.json`.
- Optionally: `events`: array of Event objects conforming to `shared/event-schema.json`.

For the MVP, it is sufficient to use only `incidents`.

Example input shape:

```json
[
  {
    "incidentId": "incident-A",
    "sessionId": "session-1",
    "tabId": 101,
    "startTime": "2026-09-11T10:00:00.000Z",
    "endTime": "2026-09-11T10:02:00.000Z",
    "domains": ["creator-platform.com", "unknown-example.com"],
    "workflowCategories": ["authentication"],
    "riskFlags": ["password_field", "login_keyword"],
    "riskScore": 40,
    "riskLevel": "medium",
    "status": "open"
  }
]
```

## 2. Output from the graph builder

The graph builder returns a JSON object:

```json
{
  "nodes": [
    {
      "id": "string",
      "type": "Session | Tab | Domain | Incident | Workflow | Download",
      "properties": {
        "any additional fields"
      }
    }
  ],
  "edges": [
    {
      "from": "node-id",
      "to": "node-id",
      "type": "relationship-type",
      "properties": {
        "any additional fields"
      }
    }
  ]
}
```

### Required node types (MVP)

- `Session`
- `Tab`
- `Domain`
- `Incident`
- `Workflow`

Example node:

```json
{
  "id": "incident-A",
  "type": "Incident",
  "properties": {
    "riskLevel": "medium",
    "riskScore": 40,
    "workflowCategories": ["authentication"]
  }
}
```

### Required edge types (MVP)

- `SESSION_CONTAINS_INCIDENT`
- `INCIDENT_INVOLVES_DOMAIN`
- `INCIDENT_INVOLVES_WORKFLOW`
- `INCIDENT_USES_TAB` (if `tabId` is present)

Example edge:

```json
{
  "from": "session-1",
  "to": "incident-A",
  "type": "SESSION_CONTAINS_INCIDENT"
}
```

Optional but useful edges:

- `DOMAIN_REDIRECTED_TO_DOMAIN`
- `INCIDENT_FOLLOWED_BY_INCIDENT` (temporal sequence)
- `DOWNLOAD_ASSOCIATED_WITH_INCIDENT`

## 3. Required graph functions

The graph module must expose (as functions or a local API) at least:

1. `buildGraph(incidents, events?)` → `{ nodes, edges }`  
   Build the full graph from incidents (and optionally events).

2. `getIncidentSubgraph(incidentId)` → `{ nodes, edges }`  
   Return all nodes and edges connected to a specific incident.

3. `findSuspiciousChains()` → array of pattern descriptions  
   Detect patterns such as:
   - “authentication → OAuth → download on unfamiliar domain”.

All outputs must be plain JSON, with no database-specific types. The implementation should be in-memory JSON (no Neo4j or external graph DB for MVP).

## 4. Alignment with backend

The graph module should:

- Treat `incidentId`, `sessionId`, `tabId`, `domains`, `workflowCategories`, `riskFlags`, `riskScore`, `riskLevel`, and `status` as the source of truth from the backend.
- Not modify incident grouping logic; it only represents relationships between existing incidents, sessions, tabs, domains, and workflows.
- Be ready to consume real incidents from:
  - `GET http://localhost:3000/api/incidents`
  - `GET http://localhost:3000/api/incidents/:incidentId/summary`
  once development moves beyond sample data.