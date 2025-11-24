const axios = require("axios");

module.exports = async function corsScanner({ url, method, headers, query, body }) {
  const report = {
    name: "CORS Misconfiguration Scanner",
    severity: "LOW",
    issues: [],
  };

  try {
    const maliciousOrigin = "https://evil-attacker.com";

    const response = await axios({
      url,
      method,
      headers: {
        ...headers,
        Origin: maliciousOrigin,
      },
      params: query,
      data: body,
      validateStatus: () => true,
    });

    const acao = response.headers["access-control-allow-origin"];
    const acc = response.headers["access-control-allow-credentials"];
    const acam = response.headers["access-control-allow-methods"];
    const acah = response.headers["access-control-allow-headers"];

    if (!acao) {
      report.issues.push("No CORS policy defined (Access-Control-Allow-Origin missing)");
      report.severity = "MEDIUM";
    }

    if (acao === "*") {
      report.issues.push("CORS allows all origins (*)");
      report.severity = "HIGH";
    }

    if (acao === maliciousOrigin) {
      report.issues.push("CORS reflects arbitrary Origin header (dangerous)");
      report.severity = "CRITICAL";
    }

    if (acao === "*" && acc === "true") {
      report.issues.push("Wildcard origin with credentials enabled");
      report.severity = "CRITICAL";
    }

    if (!acam) {
      report.issues.push("Access-Control-Allow-Methods not defined");
    }

    if (!acah) {
      report.issues.push("Access-Control-Allow-Headers not defined");
    }

    if (report.issues.length === 0) {
      report.issues.push("CORS configuration appears secure");
    }

  } catch (error) {
    report.issues.push("CORS scanner failed: " + error.message);
  }

  return report;
};
