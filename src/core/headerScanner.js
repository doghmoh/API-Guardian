const axios = require("axios");

const REQUIRED_SECURITY_HEADERS = [
  "content-security-policy",
  "x-frame-options",
  "x-content-type-options",
  "strict-transport-security",
  "referrer-policy",
  "permissions-policy",
];

const DANGEROUS_HEADERS = ["x-powered-by", "server", "x-aspnet-version"];

module.exports = async function headerScanner({
  url,
  method = "GET",
  headers = {},
}) {
  const report = {
    name: "Security Header Scanner",
    severity: "LOW",
    issues: [],
  };

  try {
    const response = await axios({
      url,
      method,
      headers,
      validateStatus: () => true,
    });

    const resHeaders = response.headers;

    // Check missing security headers
    REQUIRED_SECURITY_HEADERS.forEach((header) => {
      if (!resHeaders[header]) {
        report.issues.push(`Missing security header: ${header}`);
        report.severity = "MEDIUM";
      }
    });

    // Check dangerous headers
    DANGEROUS_HEADERS.forEach((header) => {
      if (resHeaders[header]) {
        report.issues.push(
          `Sensitive header exposed: ${header} = ${resHeaders[header]}`
        );
        report.severity = "HIGH";
      }
    });

    // Check weak CSP
    if (
      resHeaders["content-security-policy"] &&
      resHeaders["content-security-policy"].includes("unsafe-inline")
    ) {
      report.issues.push(
        "Weak Content-Security-Policy: contains unsafe-inline"
      );
      report.severity = "HIGH";
    }

    if (report.issues.length === 0) {
      report.issues.push("No header vulnerabilities detected");
    }
  } catch (error) {
    report.issues.push("Header scanner failed: " + error.message);
    report.severity = "INFO";
  }

  return report;
};
