const ALLOWED_TYPES = [
  "tab_activated",
  "tab_created",
  "navigation_started",
  "navigation_committed",
  "navigation_completed",
  "navigation_error",
  "page_scan",
  "download_started",
  "download_metadata_updated",
];

const ALLOWED_SOURCES = [
  "service_worker",
  "webNavigation",
  "content_script",
  "downloads",
];

const ALLOWED_RISK_LEVELS = ["low", "medium", "high"];

function validateEvent(req, res, next) {
  const event = req.body;

  const errors = [];

  if (!event.eventId || typeof event.eventId !== "string") {
    errors.push("eventId is required and must be a string");
  }

  if (!event.sessionId || typeof event.sessionId !== "string") {
    errors.push("sessionId is required and must be a string");
  }

  if (!event.type || !ALLOWED_TYPES.includes(event.type)) {
    errors.push(`type must be one of: ${ALLOWED_TYPES.join(", ")}`);
  }

  if (!event.source || !ALLOWED_SOURCES.includes(event.source)) {
    errors.push(`source must be one of: ${ALLOWED_SOURCES.join(", ")}`);
  }

  if (
    event.riskLevel !== undefined &&
    !ALLOWED_RISK_LEVELS.includes(event.riskLevel)
  ) {
    errors.push(`riskLevel must be one of: ${ALLOWED_RISK_LEVELS.join(", ")}`);
  }

  if (event.riskFlags !== undefined && !Array.isArray(event.riskFlags)) {
    errors.push("riskFlags must be an array");
  }

  if (event.riskReasons !== undefined && !Array.isArray(event.riskReasons)) {
    errors.push("riskReasons must be an array");
  }

  if (errors.length > 0) {
    return res.status(400).json({
      accepted: false,
      error: "INVALID_EVENT",
      details: errors,
    });
  }

  next();
}

module.exports = validateEvent;