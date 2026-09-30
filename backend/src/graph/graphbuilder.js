// const fs = require('fs');

/**
 * ============================================================
 * Creator Continuity Guard - Graph Module (MVP)
 * Implements the contract defined in graph_input_output.md
 * ============================================================
 *
 * Required functions:
 *   buildGraph(incidents, events?)   -> { nodes, edges }
 *   getIncidentSubgraph(incidentId)  -> { nodes, edges }
 *   findSuspiciousChains()           -> array of pattern descriptions
 */

// A small list of workflow-category transitions that are considered
// "suspicious chains" for the MVP. This can grow over time.
// const SUSPICIOUS_TRANSITIONS = [
//   { from: 'authentication', to: 'oauth_authorization', label: 'authentication → OAuth authorization' },
//   { from: 'oauth_authorization', to: 'download', label: 'OAuth authorization → download' },
//   { from: 'authentication', to: 'download', label: 'authentication → download' },
//   { from: 'general_browsing', to: 'authentication', label: 'general browsing → authentication on unknown domain' },
//   { from: 'general_browsing', to: 'oauth_authorization', label: 'general browsing → OAuth authorization' }
// ];
const SUSPICIOUS_TRANSITIONS = [
  {
    from: "authentication",
    to: "oauth_authorization",
    label: "Authentication followed by OAuth authorization",
    severity: "high"
  },
  {
    from: "oauth_authorization",
    to: "download",
    label: "OAuth authorization followed by download",
    severity: "high"
  },
  {
    from: "authentication",
    to: "download",
    label: "Authentication followed by download",
    severity: "high"
  },
  {
    from: "authentication",
    to: "account_recovery",
    label: "Authentication followed by account recovery",
    severity: "medium"
  },
  {
    from: "account_recovery",
    to: "authentication",
    label: "Account recovery followed by authentication",
    severity: "medium"
  }
];

function parseArray(value) {
  if (Array.isArray(value)) {
    return value;
  }

  if (!value) {
    return [];
  }

  try {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function addNode(nodesMap, id, type, properties) {
  if (!nodesMap.has(id)) {
    nodesMap.set(id, { id, type, properties });
  }
}

function addEdge(edges, edgeKeys, from, to, type, properties) {
  const key = `${from}|${type}|${to}`;
  if (!edgeKeys.has(key)) {
    edgeKeys.add(key);
    const edge = { from, to, type };
    if (properties) edge.properties = properties;
    edges.push(edge);
  }
}

/**
 * buildGraph(incidents, events?) -> { nodes, edges }
 * Builds the full graph purely from incidents (events are optional/unused in MVP).
 */
// function buildGraph(incidents, events = []) {
//   const nodesMap = new Map();
//   const edges = [];
//   const edgeKeys = new Set();

//   for (const incident of incidents) {
//     const {
//       incidentId,
//       sessionId,
//       tabId,
//       startTime,
//       endTime,
//       domains = [],
//       workflowCategories = [],
//       riskFlags = [],
//       riskScore,
//       riskLevel,
//       status
//     } = incident;

//     // --- Node: Session ---
//     const sessionNodeId = `session:${sessionId}`;
//     addNode(nodesMap, sessionNodeId, 'Session', { sessionId });

//     // --- Node: Incident ---
//     addNode(nodesMap, incidentId, 'Incident', {
//       riskLevel,
//       riskScore,
//       status,
//       startTime,
//       endTime,
//       workflowCategories,
//       riskFlags
//     });

//     // --- Edge: SESSION_CONTAINS_INCIDENT ---
//     addEdge(edges, edgeKeys, sessionNodeId, incidentId, 'SESSION_CONTAINS_INCIDENT');

//     // --- Node + Edge: Tab (only if tabId present) ---
//     if (tabId !== undefined && tabId !== null) {
//       const tabNodeId = `tab:${tabId}`;
//       addNode(nodesMap, tabNodeId, 'Tab', { tabId });
//       addEdge(edges, edgeKeys, incidentId, tabNodeId, 'INCIDENT_USES_TAB');
//     }

//     // --- Node + Edge: Domain(s) ---
//     for (const domain of domains) {
//       const domainNodeId = `domain:${domain}`;
//       addNode(nodesMap, domainNodeId, 'Domain', { domain });
//       addEdge(edges, edgeKeys, incidentId, domainNodeId, 'INCIDENT_INVOLVES_DOMAIN');
//     }

//     // --- Node + Edge: Workflow(s) ---
//     for (const category of workflowCategories) {
//       const workflowNodeId = `workflow:${category}`;
//       addNode(nodesMap, workflowNodeId, 'Workflow', { category });
//       addEdge(edges, edgeKeys, incidentId, workflowNodeId, 'INCIDENT_INVOLVES_WORKFLOW');
//     }
//   }

//   // --- Optional edge: INCIDENT_FOLLOWED_BY_INCIDENT ---
//   // Within each session, connect incidents in time order.
//   const bySession = new Map();
//   for (const incident of incidents) {
//     if (!bySession.has(incident.sessionId)) bySession.set(incident.sessionId, []);
//     bySession.get(incident.sessionId).push(incident);
//   }
//   for (const sessionIncidents of bySession.values()) {
//     const sorted = [...sessionIncidents].sort(
//       (a, b) => new Date(a.startTime) - new Date(b.startTime)
//     );
//     for (let i = 0; i < sorted.length - 1; i++) {
//       addEdge(
//         edges,
//         edgeKeys,
//         sorted[i].incidentId,
//         sorted[i + 1].incidentId,
//         'INCIDENT_FOLLOWED_BY_INCIDENT'
//       );
//     }
//   }

//   return {
//     nodes: Array.from(nodesMap.values()),
//     edges
//   };
// }
function buildGraph(incidents, events = []) {
  const nodesMap = new Map();
  const edges = [];
  const edgeKeys = new Set();

  for (const incident of incidents) {
    const {
      incidentId,
      sessionId,
      tabId,
      startTime,
      endTime,
      riskScore,
      riskLevel,
      status
    } = incident;

    const domains = parseArray(incident.domains);
    const workflowCategories = parseArray(incident.workflowCategories);
    const riskFlags = parseArray(incident.riskFlags);

    if (!incidentId || !sessionId) {
      continue;
    }

    const sessionNodeId = `session:${sessionId}`;

    addNode(nodesMap, sessionNodeId, "Session", {
      sessionId
    });

    addNode(nodesMap, incidentId, "Incident", {
      riskLevel,
      riskScore,
      status,
      startTime,
      endTime,
      domains,
      workflowCategories,
      riskFlags
    });

    addEdge(
      edges,
      edgeKeys,
      sessionNodeId,
      incidentId,
      "SESSION_CONTAINS_INCIDENT"
    );

    if (tabId !== undefined && tabId !== null) {
      const tabNodeId = `tab:${sessionId}:${tabId}`;

      addNode(nodesMap, tabNodeId, "Tab", {
        tabId,
        sessionId
      });

      addEdge(
        edges,
        edgeKeys,
        incidentId,
        tabNodeId,
        "INCIDENT_USES_TAB"
      );
    }

    for (const domain of domains) {
      if (!domain || typeof domain !== "string") {
        continue;
      }

      const domainNodeId = `domain:${domain}`;

      addNode(nodesMap, domainNodeId, "Domain", {
        domain
      });

      addEdge(
        edges,
        edgeKeys,
        incidentId,
        domainNodeId,
        "INCIDENT_INVOLVES_DOMAIN"
      );
    }

    for (const category of workflowCategories) {
      if (!category || typeof category !== "string") {
        continue;
      }

      const workflowNodeId = `workflow:${category}`;

      addNode(nodesMap, workflowNodeId, "Workflow", {
        category
      });

      addEdge(
        edges,
        edgeKeys,
        incidentId,
        workflowNodeId,
        "INCIDENT_INVOLVES_WORKFLOW"
      );
    }
  }

  const bySession = new Map();

  for (const incident of incidents) {
    if (!incident.incidentId || !incident.sessionId) {
      continue;
    }

    if (!bySession.has(incident.sessionId)) {
      bySession.set(incident.sessionId, []);
    }

    bySession.get(incident.sessionId).push(incident);
  }

  for (const sessionIncidents of bySession.values()) {
    const sorted = [...sessionIncidents].sort(
      (a, b) => new Date(a.startTime) - new Date(b.startTime)
    );

    for (let i = 0; i < sorted.length - 1; i++) {
      addEdge(
        edges,
        edgeKeys,
        sorted[i].incidentId,
        sorted[i + 1].incidentId,
        "INCIDENT_FOLLOWED_BY_INCIDENT"
      );
    }
  }

  return {
    nodes: Array.from(nodesMap.values()),
    edges
  };
}

/**
 * getIncidentSubgraph(incidentId, graph) -> { nodes, edges }
 * Returns only the nodes/edges directly connected to one incident.
 * (graph is passed in so this function stays pure/stateless for the MVP)
 */
function getIncidentSubgraph(incidentId, graph) {
  const relevantEdges = graph.edges.filter(
    e => e.from === incidentId || e.to === incidentId
  );

  const relevantNodeIds = new Set([incidentId]);
  for (const edge of relevantEdges) {
    relevantNodeIds.add(edge.from);
    relevantNodeIds.add(edge.to);
  }

  const relevantNodes = graph.nodes.filter(n => relevantNodeIds.has(n.id));

  return { nodes: relevantNodes, edges: relevantEdges };
}

/**
 * findSuspiciousChains(incidents) -> array of pattern descriptions
 * Looks for known risky workflow-category transitions between
 * consecutive incidents on the same session (and same tab, if present).
 */

// function findSuspiciousChains(incidents) {
//   const findings = [];

//   const bySession = new Map();
//   for (const incident of incidents) {
//     if (!bySession.has(incident.sessionId)) bySession.set(incident.sessionId, []);
//     bySession.get(incident.sessionId).push(incident);
//   }

//   for (const [sessionId, sessionIncidents] of bySession.entries()) {
//     const sorted = [...sessionIncidents].sort(
//       (a, b) => new Date(a.startTime) - new Date(b.startTime)
//     );

//     for (let i = 0; i < sorted.length - 1; i++) {
//       const current = sorted[i];
//       const next = sorted[i + 1];

//       for (const category of current.workflowCategories || []) {
//         for (const nextCategory of next.workflowCategories || []) {
//           const match = SUSPICIOUS_TRANSITIONS.find(
//             t => t.from === category && t.to === nextCategory
//           );
//           if (match) {
//             findings.push({
//               pattern: match.label,
//               sessionId,
//               tabId: current.tabId,
//               incidentIds: [current.incidentId, next.incidentId],
//               domainsInvolved: [
//                 ...new Set([...(current.domains || []), ...(next.domains || [])])
//               ],
//               combinedRiskScore: (current.riskScore || 0) + (next.riskScore || 0)
//             });
//           }
//         }
//       }
//     }
//   }

//   return findings;
// }

function parseWorkflowCategories(cat) {
  if (!cat) return [];
  if (Array.isArray(cat)) return cat;
  try {
    const parsed = JSON.parse(cat);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function findSuspiciousChains(incidents) {
  const findings = [];

  const bySession = new Map();
  for (const incident of incidents) {
    if (!bySession.has(incident.sessionId)) bySession.set(incident.sessionId, []);
    bySession.get(incident.sessionId).push(incident);
  }

  for (const [sessionId, sessionIncidents] of bySession.entries()) {
    const sorted = [...sessionIncidents].sort(
      (a, b) => new Date(a.startTime) - new Date(b.startTime)
    );

    for (let i = 0; i < sorted.length - 1; i++) {
      const current = sorted[i];
      const next = sorted[i + 1];

      const curCats = parseWorkflowCategories(current.workflowCategories);
      const nextCats = parseWorkflowCategories(next.workflowCategories);

      for (const category of curCats) {
        for (const nextCategory of nextCats) {
          const match = SUSPICIOUS_TRANSITIONS.find(
            t => t.from === category && t.to === nextCategory
          );
          if (match) {
            findings.push({
              pattern: match.label,
              sessionId,
              tabId: current.tabId,
              incidentIds: [current.incidentId, next.incidentId],
              domainsInvolved: [
                ...new Set([
                  ...(parseDomains(current.domains) || []),
                  ...(parseDomains(next.domains) || [])
                ])
              ],
              combinedRiskScore: (current.riskScore || 0) + (next.riskScore || 0)
            });
          }
        }
      }
    }
  }

  return findings;
}

function parseDomains(cat) {
  if (!cat) return [];
  if (Array.isArray(cat)) return cat;
  try {
    const parsed = JSON.parse(cat);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

module.exports = { buildGraph, getIncidentSubgraph, findSuspiciousChains };

// --- Manual test run when executed directly (node graphbuilder.js) ---
// if (require.main === module) {
//   const incidents = JSON.parse(fs.readFileSync('./sample-incidents.json', 'utf-8'));

//   const graph = buildGraph(incidents);
//   console.log('=== FULL GRAPH ===');
//   console.log(JSON.stringify(graph, null, 2));

//   console.log('\n=== SUBGRAPH FOR incident-A ===');
//   console.log(JSON.stringify(getIncidentSubgraph('incident-A', graph), null, 2));

//   console.log('\n=== SUSPICIOUS CHAINS ===');
//   console.log(JSON.stringify(findSuspiciousChains(incidents), null, 2));
// }
