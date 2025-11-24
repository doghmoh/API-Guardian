const axios = require("axios");

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

module.exports = async function rateLimitScanner({ url, method, headers, query, body }) {
  const report = {
    name: "Rate Limit / Brute-Force Check",
    severity: "LOW",
    issues: [],
  };

  try {
    const MAX_ATTEMPTS = 20;
    const DELAY_MS = 100; // 10 requests/sec
    let blocked = false;

    for (let i = 0; i < MAX_ATTEMPTS; i++) {
      const response = await axios({
        url,
        method,
        headers,
        params: query,
        data: body,
        validateStatus: () => true,
      });

      if (response.status === 429) {
        blocked = true;
        report.issues.push("Rate limiting detected (HTTP 429)");
        report.severity = "MEDIUM";

        if (response.headers["retry-after"]) {
          report.issues.push(
            `Retry-After header present: ${response.headers["retry-after"]} seconds`
          );
        }
        break;
      }

      // Optional: stop early if status indicates forbidden
      if (response.status === 403) {
        report.issues.push("Request blocked (HTTP 403)");
        report.severity = "MEDIUM";
        blocked = true;
        break;
      }

      await sleep(DELAY_MS);
    }

    if (!blocked) {
      report.issues.push("No rate limiting detected — vulnerable to brute-force");
      report.severity = "HIGH";
    }
  } catch (error) {
    report.issues.push("Rate limit scanner failed: " + error.message);
  }

  return report;
};
