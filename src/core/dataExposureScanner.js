const axios = require("axios");

const SENSITIVE_PATTERNS = [
  { name: "Password Leak", regex: /password|passwd|pwd/i, severity: "CRITICAL" },
  { name: "JWT Token Leak", regex: /eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+/, severity: "CRITICAL" },
  { name: "API Key Leak", regex: /api_key|apikey|secret_key|private_key/i, severity: "HIGH" },
  { name: "Credit Card Leak", regex: /\b(?:\d[ -]*?){13,16}\b/, severity: "CRITICAL" },
  { name: "Email Leakage", regex: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i, severity: "MEDIUM" },
  { name: "Phone Number Leakage", regex: /\+?\d{8,15}/, severity: "LOW" },
  { name: "Stack Trace Exposure", regex: /Exception|Traceback|at\s.*\(.+:\d+\)/i, severity: "HIGH" }
];

module.exports = async function dataExposureScanner({ url, method, headers, query, body }) {
  const report = {
    name: "Sensitive Data Exposure Scanner",
    severity: "LOW",
    issues: [],
  };

  try {
    const response = await axios({
      url,
      method,
      headers,
      params: query,
      data: body,
      validateStatus: () => true,
    });

    const content = typeof response.data === "string"
      ? response.data
      : JSON.stringify(response.data);

    for (let pattern of SENSITIVE_PATTERNS) {
      if (pattern.regex.test(content)) {
        report.issues.push(pattern.name);

        // Set highest severity found
        if (pattern.severity === "CRITICAL") report.severity = "CRITICAL";
        else if (pattern.severity === "HIGH" && report.severity !== "CRITICAL")
          report.severity = "HIGH";
        else if (pattern.severity === "MEDIUM" && report.severity === "LOW")
          report.severity = "MEDIUM";
      }
    }

    if (report.issues.length === 0) {
      report.issues.push("No sensitive data exposure detected");
    }
  } catch (error) {
    report.issues.push("Data exposure scan failed: " + error.message);
  }

  return report;
};
