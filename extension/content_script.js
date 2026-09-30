const loginKeywords = [
  "login",
  "log in",
  "sign in",
  "signin"
];

const oauthKeywords = [
  "authorize",
  "authorization",
  "consent",
  "allow access",
  "permissions",
  "continue with google",
  "sign in with google"
];

const recoveryKeywords = [
  "forgot password",
  "reset password",
  "recover account",
  "account recovery",
  "reset your password"
];

const securityAlertKeywords = [
  "security alert",
  "suspicious activity",
  "unusual activity",
  "new sign-in",
  "new login",
  "account compromised"
];

const verificationKeywords = [
  "verify your account",
  "verify account",
  "confirm your identity",
  "identity verification",
  "verify your identity"
];

function containsAny(text, keywords) {
  return keywords.some((keyword) => text.includes(keyword));
}

function scanPage() {
  const pageText =
    document.body?.innerText?.toLowerCase() || "";

  const pageTitle =
    document.title?.toLowerCase() || "";

  const currentUrl =
    location.href.toLowerCase();

  const hasPasswordField =
    document.querySelector('input[type="password"]') !== null;

  const hasEmailField =
    document.querySelector('input[type="email"]') !== null;

  const hasLoginKeyword =
    containsAny(pageText, loginKeywords) ||
    containsAny(pageTitle, loginKeywords) ||
    containsAny(currentUrl, ["login", "signin", "sign-in"]);

  const hasOAuthKeyword =
    containsAny(pageText, oauthKeywords) ||
    containsAny(pageTitle, oauthKeywords);

  const hasRecoveryKeyword =
    containsAny(pageText, recoveryKeywords) ||
    containsAny(pageTitle, recoveryKeywords) ||
    containsAny(currentUrl, ["recover", "reset-password"]);

  const hasSecurityAlertKeyword =
    containsAny(pageText, securityAlertKeywords) ||
    containsAny(pageTitle, securityAlertKeywords);

  const hasVerifyAccountKeyword =
    containsAny(pageText, verificationKeywords) ||
    containsAny(pageTitle, verificationKeywords);

  const isPossibleRecoveryPage =
    hasRecoveryKeyword ||
    hasSecurityAlertKeyword ||
    hasVerifyAccountKeyword;

  const riskFlags = [];

  if (hasPasswordField) {
    riskFlags.push("password_field");
  }

  if (hasEmailField) {
    riskFlags.push("email_field");
  }

  if (hasLoginKeyword) {
    riskFlags.push("login_keyword");
  }

  if (hasOAuthKeyword) {
    riskFlags.push("oauth_keyword");
  }

  if (hasRecoveryKeyword) {
    riskFlags.push("recovery_keyword");
  }

  if (hasSecurityAlertKeyword) {
    riskFlags.push("security_alert_keyword");
  }

  if (hasVerifyAccountKeyword) {
    riskFlags.push("verification_keyword");
  }

  let workflowCategory = "general_browsing";

  if (hasOAuthKeyword) {
    workflowCategory = "oauth_authorization";
  } else if (isPossibleRecoveryPage) {
    workflowCategory = "account_recovery";
  } else if (hasLoginKeyword || hasPasswordField) {
    workflowCategory = "authentication";
  }

  const signal = {
    type: "page_scan",
    source: "content_script",

    url: location.href,
    title: document.title || "",

    hasPasswordField,
    hasEmailField,
    hasLoginKeyword,
    hasOAuthKeyword,

    hasRecoveryKeyword,
    hasSecurityAlertKeyword,
    hasVerifyAccountKeyword,
    isPossibleRecoveryPage,

    workflowCategory,
    riskFlags,

    timestamp: Date.now()
  };

  chrome.runtime.sendMessage({
    type: "PAGE_SIGNAL",
    payload: signal
  });
}

scanPage();

setTimeout(scanPage, 1000);
setTimeout(scanPage, 3000);