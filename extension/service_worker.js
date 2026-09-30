const BACKEND_URL = "http://localhost:3000/api/events";
const EVENTS_KEY = "ccg_events";
const REDIRECT_CHAIN_WINDOW_MS = 10_000;
const MAX_REDIRECT_HOPS = 10;

const TRUSTED_CREATOR_DOMAINS = [
  "google.com",
  "youtube.com",
  "instagram.com",
  "facebook.com",
  "tiktok.com",
  "x.com",
  "linkedin.com",
  "canva.com",
  "notion.so",
  "github.com",
  "leetcode.com"
];

async function sendEventToBackend(event) {
  try {
    const response = await fetch(BACKEND_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify(event)
    });

    if (!response.ok) {
      throw new Error(`Backend returned ${response.status}`);
    }

    return true;
  } catch (error) {
    console.warn("Event was not sent to backend:", error.message);
    return false;
  }
}

function classifyWorkflow(domain) {
  const rules = {
    publishing: [
      "youtube.com",
      "studio.youtube.com",
      "tiktok.com"
    ],

    social_media: [
      "instagram.com",
      "facebook.com",
      "x.com",
      "linkedin.com"
    ],

    cloud_storage: [
      "drive.google.com",
      "dropbox.com",
      "onedrive.live.com"
    ],

    communication: [
      "gmail.com",
      "mail.google.com",
      "discord.com",
      "slack.com"
    ],

    sponsorship: [
      "aspire.io",
      "impact.com"
    ],

    development: [
      "github.com",
      "gitlab.com"
    ],

    design: [
      "canva.com",
      "figma.com"
    ],

    authentication: [
      "accounts.google.com",
      "login.microsoftonline.com"
    ]
  };

  for (const [category, domains] of Object.entries(rules)) {
    const matched = domains.some(
      (knownDomain) =>
        domain === knownDomain ||
        domain.endsWith(`.${knownDomain}`)
    );

    if (matched) {
      return {
        workflowCategory: category,
        platformCategory: domain
      };
    }
  }

  return {
    workflowCategory: "general_browsing",
    platformCategory: "unknown"
  };
}

async function getSessionId() {
  const data = await chrome.storage.session.get("ccg_session_id");

  if (data.ccg_session_id) {
    return data.ccg_session_id;
  }

  const sessionId = crypto.randomUUID();

  await chrome.storage.session.set({
    ccg_session_id: sessionId
  });

  return sessionId;
}
function getSafeFilename(filePath) {
  if (!filePath) {
    return "";
  }

  return filePath.split(/[\\/]/).pop();
}
function redactUrl(rawUrl) {
  try {
    const url = new URL(rawUrl);

    if (url.protocol === "blob:") {
      return {
        origin: "blob:",
        path: "",
        safeUrl: "blob:",
        domain: ""
      };
    }

    if (url.protocol === "data:") {
      return {
        origin: "data:",
        path: "",
        safeUrl: "data:",
        domain: ""
      };
    }

    if (url.protocol === "file:") {
      return {
        origin: "file:",
        path: "",
        safeUrl: "file:",
        domain: ""
      };
    }

    if (url.protocol === "chrome:") {
      return {
        origin: "chrome:",
        path: url.pathname,
        safeUrl: `chrome://${url.hostname}${url.pathname}`,
        domain: url.hostname
      };
    }

    return {
      origin: url.origin,
      path: url.pathname,
      safeUrl: `${url.origin}${url.pathname}`,
      domain: url.hostname.replace(/^www\./, "")
    };
  } catch {
    return {
      origin: "",
      path: "",
      safeUrl: "",
      domain: ""
    };
  }
}

function getDomain(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}

function isTrustedDomain(domain) {
  return TRUSTED_CREATOR_DOMAINS.some(
    (trustedDomain) =>
      domain === trustedDomain ||
      domain.endsWith(`.${trustedDomain}`)
  );
}

function getEventFingerprint(event) {
  return JSON.stringify({
    type: event.type,
    tabId: event.tabId ?? null,
    domain: event.domain || getDomain(event.url || ""),
    path: event.path || redactUrl(event.url || "").path,

    hasPasswordField: event.hasPasswordField ?? null,
    hasEmailField: event.hasEmailField ?? null,
    hasLoginKeyword: event.hasLoginKeyword ?? null,
    hasOAuthKeyword: event.hasOAuthKeyword ?? null,

    hasRecoveryKeyword: event.hasRecoveryKeyword ?? null,
    hasSecurityAlertKeyword:
      event.hasSecurityAlertKeyword ?? null,
    hasVerifyAccountKeyword:
      event.hasVerifyAccountKeyword ?? null,

    riskFlags: [...(event.riskFlags || [])].sort()
  });
}

function isRecentDuplicate(events, newEvent) {
  const newFingerprint =
    getEventFingerprint(newEvent);

  const now = Date.now();

  return events
    .slice(-30)
    .some((oldEvent) => {
      const oldFingerprint =
        getEventFingerprint(oldEvent);

      const oldTime = new Date(
        oldEvent.observedAt
      ).getTime();

      const withinFiveSeconds =
        !Number.isNaN(oldTime) &&
        now - oldTime <= 5000;

      return (
        oldFingerprint === newFingerprint &&
        withinFiveSeconds
      );
    });
}

function assessRisk(event) {
  let score = 0;
  const reasons = [];

  if (event.type === "page_scan") {
    if (event.hasPasswordField) {
      score += 10;
      reasons.push("Password field detected");
    }

    if (event.hasEmailField) {
      score += 5;
      reasons.push("Email field detected");
    }

    if (event.hasLoginKeyword) {
      score += 10;
      reasons.push("Login-related text detected");
    }

    if (event.hasOAuthKeyword) {
      score += 15;
      reasons.push("OAuth or permission-related text detected");
    }

    const domain = getDomain(event.url);

    if (event.hasRecoveryKeyword) {
      score += 10;
      reasons.push("Account-recovery wording detected");
    }

    if (event.hasSecurityAlertKeyword) {
      score += 10;
      reasons.push("Security-alert wording detected");
    }

    if (event.hasVerifyAccountKeyword) {
      score += 10;
      reasons.push("Account-verification wording detected");
    }

    if (event.isPossibleRecoveryPage && !isTrustedDomain(domain)) {
      score += 25;
      reasons.push(
        "Recovery-like page detected on an unfamiliar domain"
      );
    }
  }

  if (event.type === "navigation_committed") {
    if (event.domainChanged) {
      score += 5;
      reasons.push("Navigation changed to a different domain");
    }

    if (event.isRedirect && event.domainChanged) {
      score += 15;
      reasons.push("Redirect changed to a different domain");
    }

    if (event.redirectHopCount >= 3) {
      score += 10;
      reasons.push("Multiple redirects detected");
    }
  }
  let level = "low";

  if (score >= 40) {
    level = "high";
  } else if (score >= 20) {
    level = "medium";
  }

  return {
    riskScore: score,
    riskLevel: level,
    riskReasons: reasons
  };
}

function isMainFrame(details) {
  return details.frameId === 0;
}

function getRedirectTypes(transitionQualifiers = []) {
  return transitionQualifiers.filter(
    (qualifier) =>
      qualifier === "client_redirect" ||
      qualifier === "server_redirect"
  );
}

function createNavigationHop(url) {
  const safeUrlData = redactUrl(url);

  return {
    url: safeUrlData.safeUrl,
    domain: safeUrlData.domain
  };
}

async function getRedirectChain(tabId) {
  const key = `redirect_chain_${tabId}`;
  const data = await chrome.storage.session.get(key);

  return data[key] || null;
}

async function saveRedirectChain(tabId, chain) {
  const key = `redirect_chain_${tabId}`;

  await chrome.storage.session.set({
    [key]: chain
  });
}

async function clearRedirectChain(tabId) {
  const key = `redirect_chain_${tabId}`;
  await chrome.storage.session.remove(key);
}

async function getEvents() {
  const data = await chrome.storage.local.get(EVENTS_KEY);
  return data[EVENTS_KEY] || [];
}

async function saveEvents(events) {
  await chrome.storage.local.set({ [EVENTS_KEY]: events });
}

async function saveEvent(event) {
  const sessionId = await getSessionId();

  const safeUrlData = redactUrl(event.url || "");
  const workflow = classifyWorkflow(safeUrlData.domain);
  const previousUrlData = redactUrl(event.previousUrl || "");

  const eventForAssessment = {
    ...event,
    url: safeUrlData.safeUrl,
    previousUrl: previousUrlData.safeUrl
  };

  const riskAssessment = assessRisk(eventForAssessment);

  const enrichedEvent = {
    schemaVersion: 1,
    frameId: event.frameId ?? null,
    eventId: crypto.randomUUID(),
    sessionId,
    observedAt: new Date().toISOString(),

    type: event.type,
    source: event.source || "service_worker",

    tabId: event.tabId ?? null,

    url: safeUrlData.safeUrl,
    origin: safeUrlData.origin,
    path: safeUrlData.path,
    domain: safeUrlData.domain,

    previousUrl: previousUrlData.safeUrl,
    previousDomain:
      event.previousDomain || previousUrlData.domain,
    currentDomain:
      event.currentDomain || safeUrlData.domain,
    domainChanged: event.domainChanged ?? false,

    isRedirect: event.isRedirect ?? false,
    redirectTypes: event.redirectTypes || [],
    redirectChainId: event.redirectChainId || null,
    redirectHopCount: event.redirectHopCount ?? 0,
    redirectDomains: event.redirectDomains || [],
    redirectUrls: event.redirectUrls || [],

    transitionType: event.transitionType || null,
    transitionQualifiers: event.transitionQualifiers || [],

    title: event.title || "",
    hasPasswordField: event.hasPasswordField ?? null,
    hasEmailField: event.hasEmailField ?? null,
    hasLoginKeyword: event.hasLoginKeyword ?? null,
    hasOAuthKeyword: event.hasOAuthKeyword ?? null,
    hasRecoveryKeyword: event.hasRecoveryKeyword ?? null,
    hasSecurityAlertKeyword: event.hasSecurityAlertKeyword ?? null,
    hasVerifyAccountKeyword: event.hasVerifyAccountKeyword ?? null,
    isPossibleRecoveryPage: event.isPossibleRecoveryPage ?? null,
    workflowCategory: event.workflowCategory || workflow.workflowCategory,
    platformCategory: event.platformCategory || workflow.platformCategory,

    downloadId: event.downloadId ?? null,
    filename: event.filename || "",
    mime: event.mime || "",
    fileSize: event.fileSize ?? null,
    danger: event.danger || null,
    downloadState: event.downloadState || null,

    error: event.error || null,

    riskFlags: event.riskFlags || [],
    riskScore: riskAssessment.riskScore,
    riskLevel: riskAssessment.riskLevel,
    riskReasons: riskAssessment.riskReasons
  };

  // const events = await getEvents();
  // events.push(enrichedEvent);

  // await saveEvents(events.slice(-100));

  const events = await getEvents();

  if (isRecentDuplicate(events, enrichedEvent)) {
    return;
  }

  events.push(enrichedEvent);

  await saveEvents(events.slice(-100));

  await sendEventToBackend(enrichedEvent); // sending events to backend

  chrome.runtime.sendMessage(
    {
      type: "NEW_EVENT",
      payload: enrichedEvent
    },
    () => {
      if (chrome.runtime.lastError) {
        console.log("Side panel is not currently open.");
      }
    }
  );
}

chrome.tabs.onActivated.addListener(async (activeInfo) => {
  await saveEvent({
    type: "tab_activated",
    tabId: activeInfo.tabId,
    timestamp: Date.now()
  });
});

chrome.tabs.onCreated.addListener(async (tab) => {
  await saveEvent({
    type: "tab_created",
    tabId: tab.id,
    url: tab.pendingUrl || tab.url || "",
    timestamp: Date.now()
  });
});

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) {
    return;
  }

  await saveEvent({
    type: "navigation_started",
    source: "webNavigation",
    tabId: details.tabId,
    frameId: details.frameId,
    url: details.url,
    transitionType: details.transitionType || null,
    transitionQualifiers: details.transitionQualifiers || []
  });
});


chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (!isMainFrame(details)) {
    return;
  }

  const previousData = await chrome.storage.session.get(
    `last_url_${details.tabId}`
  );

  const previousUrl =
    previousData[`last_url_${details.tabId}`] || "";

  const previousDomain = getDomain(previousUrl);
  const currentDomain = getDomain(details.url);

  const domainChanged =
    previousDomain !== "" &&
    currentDomain !== "" &&
    previousDomain !== currentDomain;

  const transitionQualifiers =
    details.transitionQualifiers || [];

  const redirectTypes =
    getRedirectTypes(transitionQualifiers);

  const isRedirect = redirectTypes.length > 0;

  let redirectChainId = null;
  let redirectHopCount = 0;
  let redirectUrls = [];
  let redirectDomains = [];

  if (isRedirect) {
    const existingChain =
      await getRedirectChain(details.tabId);

    const now = Date.now();

    const chainIsRecent =
      existingChain &&
      now - existingChain.lastObservedAt <= REDIRECT_CHAIN_WINDOW_MS;

    if (chainIsRecent) {
      redirectChainId = existingChain.redirectChainId;

      const currentHop = createNavigationHop(details.url);

      const alreadyExists = existingChain.hops.some(
        (hop) => hop.url === currentHop.url
      );

      const updatedHops = alreadyExists
        ? existingChain.hops
        : [...existingChain.hops, currentHop];

      const limitedHops =
        updatedHops.slice(-MAX_REDIRECT_HOPS);

      redirectUrls = limitedHops.map((hop) => hop.url);
      redirectDomains = [
        ...new Set(limitedHops.map((hop) => hop.domain))
      ];

      redirectHopCount = limitedHops.length;
    } else {
      redirectChainId = crypto.randomUUID();

      const hops = [];

      if (previousUrl) {
        hops.push(createNavigationHop(previousUrl));
      }

      hops.push(createNavigationHop(details.url));

      const limitedHops =
        hops.slice(-MAX_REDIRECT_HOPS);

      redirectUrls = limitedHops.map((hop) => hop.url);
      redirectDomains = [
        ...new Set(limitedHops.map((hop) => hop.domain))
      ];

      redirectHopCount = limitedHops.length;
    }

    await saveRedirectChain(details.tabId, {
      redirectChainId,
      hops: redirectUrls.map((url) => createNavigationHop(url)),
      lastObservedAt: now
    });
  } else {
    await clearRedirectChain(details.tabId);
  }

  await saveEvent({
    type: "navigation_committed",
    source: "webNavigation",
    tabId: details.tabId,
    frameId: details.frameId,
    url: details.url,

    previousUrl,
    previousDomain,
    currentDomain,
    domainChanged,

    isRedirect,
    redirectTypes,
    redirectChainId,
    redirectHopCount,
    redirectUrls,
    redirectDomains,

    transitionType: details.transitionType || null,
    transitionQualifiers
  });

  await chrome.storage.session.set({
    [`last_url_${details.tabId}`]: details.url
  });
});


chrome.webNavigation.onCompleted.addListener(async (details) => {
  if (details.frameId !== 0) {
    return;
  }

  await saveEvent({
    type: "navigation_completed",
    source: "webNavigation",
    tabId: details.tabId,
    frameId: details.frameId,
    url: details.url
  });
});


chrome.webNavigation.onErrorOccurred.addListener(async (details) => {
  if (details.frameId !== 0) {
    return;
  }

  await saveEvent({
    type: "navigation_error",
    source: "webNavigation",
    tabId: details.tabId,
    frameId: details.frameId,
    url: details.url,
    error: details.error
  });
});

chrome.runtime.onMessage.addListener((message, sender) => {
  if (message.type === "PAGE_SIGNAL") {
    const pageSignal = {
      ...message.payload,
      tabId: sender.tab?.id || null,
      source: "content_script"
    };

    saveEvent(pageSignal);
  }
});

// chrome.downloads.onCreated.addListener(async (downloadItem) => {
//   await saveEvent({
//     type: "download_started",
//     source: "downloads",
//     downloadId: downloadItem.id,
//     tabId: downloadItem.tabId ?? null,
//     url: downloadItem.finalUrl || downloadItem.url || "",
//     filename: getSafeFilename(downloadItem.filename),
//     mime: downloadItem.mime || "",
//     fileSize: downloadItem.fileSize ?? null,
//     danger: downloadItem.danger || "unknown",
//     downloadState: downloadItem.state || "in_progress"
//   });
// });

const seenDownloadIds = new Set();

chrome.downloads.onCreated.addListener((downloadItem) => {
  // Ignore very old downloads
  const tenSecondsMs = 10 * 1000;
  const now = Date.now();
  const startTime = new Date(downloadItem.startTime).getTime();

  if (now - startTime > tenSecondsMs) {
    // Likely an old download being re-reported; ignore
    return;
  }

  if (seenDownloadIds.has(downloadItem.id)) {
    return;
  }
  seenDownloadIds.add(downloadItem.id);

  const event = {
    schemaVersion: 1,
    eventId: crypto.randomUUID(),
    sessionId,
    observedAt: new Date().toISOString(),
    type: "download_started",
    source: "downloads",
    tabId: downloadItem.tabId || null,
    url: downloadItem.url || "",
    origin: safeOrigin(downloadItem.url || ""),
    path: safePath(downloadItem.url || ""),
    domain: safeDomain(downloadItem.url || ""),
    previousUrl: "",
    previousDomain: "",
    currentDomain: "",
    domainChanged: false,
    isRedirect: false,
    redirectTypes: [],
    redirectChainId: null,
    redirectHopCount: 0,
    redirectDomains: [],
    redirectUrls: [],
    transitionType: null,
    transitionQualifiers: [],
    title: "",
    hasPasswordField: null,
    hasEmailField: null,
    hasLoginKeyword: null,
    hasOAuthKeyword: null,
    hasRecoveryKeyword: null,
    hasSecurityAlertKeyword: null,
    hasVerifyAccountKeyword: null,
    isPossibleRecoveryPage: null,
    workflowCategory: "general_browsing",
    platformCategory: "unknown",
    downloadId: downloadItem.id,
    filename: downloadItem.filename || "",
    mime: downloadItem.mime || "",
    fileSize: downloadItem.fileSize || null,
    danger: downloadItem.danger || null,
    downloadState: downloadItem.state || null,
    error: null,
    riskFlags: [],
    riskScore: 0,
    riskLevel: "low",
    riskReasons: [],
  };
  sendEventToBackend(event);
});

chrome.downloads.onChanged.addListener(async (delta) => {
  const filenameChanged = Boolean(delta.filename);

  const downloadCompleted =
    delta.state?.current === "complete";

  if (!filenameChanged && !downloadCompleted) {
    return;
  }

  const results = await chrome.downloads.search({
    id: delta.id
  });

  const downloadItem = results[0];

  if (!downloadItem) {
    return;
  }

  await saveEvent({
    type: "download_metadata_updated",
    source: "downloads",
    downloadId: downloadItem.id,
    tabId: downloadItem.tabId ?? null,
    url: downloadItem.finalUrl || downloadItem.url || "",
    filename: getSafeFilename(downloadItem.filename),
    mime: downloadItem.mime || "",
    fileSize: downloadItem.fileSize ?? null,
    danger: downloadItem.danger || "unknown",
    downloadState: downloadItem.state || "unknown"
  });
});