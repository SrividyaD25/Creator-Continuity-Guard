function redactUrl(url) {
  if (!url) return "";

  try {
    const u = new URL(url);

    // Remove query and fragment entirely for MVP
    u.search = "";
    u.hash = "";

    // For blob: and data: URLs, keep only the scheme
    if (u.protocol === "blob:" || u.protocol === "data:") {
      return u.protocol;
    }

    return u.toString();
  } catch {
    // If URL parsing fails, return a safe placeholder
    return "invalid_url";
  }
}

function safeDomain(url) {
  if (!url) return "";
  try {
    const u = new URL(url);
    return u.hostname || "";
  } catch {
    return "";
  }
}

function safeOrigin(url) {
  if (!url) return "";
  try {
    const u = new URL(url);
    return u.origin || "";
  } catch {
    return "";
  }
}

function safePath(url) {
  if (!url) return "";
  try {
    const u = new URL(url);
    return u.pathname || "";
  } catch {
    return "";
  }
}

module.exports = {
  redactUrl,
  safeDomain,
  safeOrigin,
  safePath,
};