const axios = require("axios");

module.exports = async function authScanner({ url, method, headers, query, body }) {
  const report = {
    name: "Authentication Security Check",
    severity: "LOW",
    issues: [],
  };

  try {
    // 1. Request without token
    const noAuthResponse = await axios({
      url,
      method,
      params: query,
      data: body,
      validateStatus: () => true,
    });

    if (noAuthResponse.status < 401) {
      report.issues.push("Endpoint accessible without authentication");
      report.severity = "HIGH";
    }

    // 2. Check Authorization header format
    if (headers.authorization) {
      const auth = headers.authorization;

      if (!auth.startsWith("Bearer ")) {
        report.issues.push("Authorization header not using Bearer schema");
        report.severity = "MEDIUM";
      }

      const token = auth.replace("Bearer ", "");

      // Basic JWT structure check
      const parts = token.split(".");
      if (parts.length !== 3) {
        report.issues.push("Invalid JWT structure");
        report.severity = "HIGH";
      } else {
        // Decode JWT payload (no verification)
        try {
          const payload = JSON.parse(
            Buffer.from(parts[1], "base64").toString("utf8")
          );

          if (!payload.exp) {
            report.issues.push("JWT has no expiration (exp claim missing)");
            report.severity = "HIGH";
          }
        } catch {
          report.issues.push("Unable to decode JWT payload");
          report.severity = "HIGH";
        }
      }
    } else {
      report.issues.push("Authorization header missing");
      report.severity = "HIGH";
    }
  } catch (error) {
    report.issues.push("Auth scanner failed: " + error.message);
    report.severity = "LOW";
  }

  if (report.issues.length === 0) {
    report.issues.push("No authentication issues detected");
  }

  return report;
};
