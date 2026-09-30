// src/debug-transitions.js
const db = require("./config/database");

const incidents = db
  .prepare("SELECT * FROM incidents ORDER BY startTime ASC")
  .all();

// Helper to safely parse workflowCategories (stored as JSON string)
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

// Group by session
const bySession = new Map();
for (const inc of incidents) {
  if (!bySession.has(inc.sessionId)) {
    bySession.set(inc.sessionId, []);
  }
  bySession.get(inc.sessionId).push(inc);
}

const transitions = new Map(); // key: "from|to" -> count

for (const [sessionId, list] of bySession.entries()) {
  const sorted = [...list].sort(
    (a, b) => new Date(a.startTime) - new Date(b.startTime)
  );

  for (let i = 0; i < sorted.length - 1; i++) {
    const cur = sorted[i];
    const nxt = sorted[i + 1];

    const curCats = parseWorkflowCategories(cur.workflowCategories);
    const nxtCats = parseWorkflowCategories(nxt.workflowCategories);

    for (const c of curCats) {
      for (const n of nxtCats) {
        const key = `${c}|${n}`;
        transitions.set(key, (transitions.get(key) || 0) + 1);
      }
    }
  }
}

console.log("Distinct workflow transitions (From -> To) and counts:");
for (const [key, count] of [...transitions.entries()].sort()) {
  const [from, to] = key.split("|");
  console.log(`${from} -> ${to}  (count: ${count})`);
}