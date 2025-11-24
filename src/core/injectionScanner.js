const axios = require("axios");

const SQL_PAYLOADS = [
  "' OR '1'='1",
  "';--",
  "\" OR \"1\"=\"1",
  "' OR 1=1--"
];

const NOSQL_PAYLOADS = [
  { "$ne": null },
  { "$gt": "" }
];

const CMD_PAYLOADS = [
  "test; ls",
  "test && whoami",
  "test | id"
];

function mutateObject(obj, payload) {
  if (!obj || typeof obj !== "object") return obj;

  const mutated = { ...obj };

  for (let key in mutated) {
    if (typeof mutated[key] === "string") {
      mutated[key] = payload;
    }
  }

  return mutated;
}

module.exports = async function injectionScanner({ url, method, headers, query, body }) {
  const report = {
    name: "Injection Vulnerability Scanner",
    severity: "LOW",
    issues: [],
  };

  try {
    const baseline = await axios({
      url,
      method,
      headers,
      params: query,
      data: body,
      validateStatus: () => true,
    });

    // ---- SQL Injection Test ----
    for (const payload of SQL_PAYLOADS) {
      const injectedQuery = mutateObject(query, payload);

      const response = await axios({
        url,
        method,
        headers,
        params: injectedQuery,
        data: body,
        validateStatus: () => true,
      });

      if (
        response.status === 200 &&
        typeof response.data === "string" &&
        response.data.match(/sql|syntax|mysql|psql|sqlite/i)
      ) {
        report.issues.push("Possible SQL Injection detected");
        report.severity = "CRITICAL";
        break;
      }
    }

    // ---- NoSQL Injection Test ----
    for (const payload of NOSQL_PAYLOADS) {
      const injectedBody = mutateObject(body, payload);

      const response = await axios({
        url,
        method,
        headers,
        params: query,
        data: injectedBody,
        validateStatus: () => true,
      });

      if (response.status === 200 && JSON.stringify(response.data) !== JSON.stringify(baseline.data)) {
        report.issues.push("Possible NoSQL Injection detected");
        report.severity = "HIGH";
        break;
      }
    }

    // ---- Command Injection Test ----
    for (const payload of CMD_PAYLOADS) {
      const injectedBody = mutateObject(body, payload);

      const response = await axios({
        url,
        method,
        headers,
        params: query,
        data: injectedBody,
        validateStatus: () => true,
      });

      if (
        typeof response.data === "string" &&
        response.data.match(/root|www-data|uid=|gid=/i)
      ) {
        report.issues.push("Possible Command Injection detected");
        report.severity = "CRITICAL";
        break;
      }
    }

    if (report.issues.length === 0) {
      report.issues.push("No injection vulnerabilities detected");
    }
  } catch (error) {
    report.issues.push("Injection scanner failed: " + error.message);
  }

  return report;
};
