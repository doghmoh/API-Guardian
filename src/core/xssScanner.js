const axios = require("axios");

const XSS_PAYLOADS = [
  `<script>alert('xss')</script>`,
  `"><img src=x onerror=alert('xss')>`,
  `'><svg/onload=alert(1)>`,
  `<body onload=alert('xss')>`
];

function injectPayload(obj, payload) {
  if (!obj || typeof obj !== "object") return obj;
  const injected = { ...obj };

  for (let key in injected) {
    if (typeof injected[key] === "string") {
      injected[key] = payload;
    }
  }
  return injected;
}

module.exports = async function xssScanner({ url, method, headers, query, body }) {
  const report = {
    name: "XSS Vulnerability Scanner",
    severity: "LOW",
    issues: [],
  };

  try {
    for (let payload of XSS_PAYLOADS) {
      const injectedQuery = injectPayload(query, payload);
      const injectedBody = injectPayload(body, payload);

      const response = await axios({
        url,
        method,
        headers,
        params: injectedQuery,
        data: injectedBody,
        validateStatus: () => true,
      });

      const responseText =
        typeof response.data === "string"
          ? response.data
          : JSON.stringify(response.data);

      if (responseText.includes(payload)) {
        report.issues.push("Possible Reflected XSS vulnerability detected");
        report.severity = "HIGH";
        break;
      }
    }

    if (report.issues.length === 0) {
      report.issues.push("No XSS vulnerability detected");
    }
  } catch (error) {
    report.issues.push("XSS scanner failed: " + error.message);
  }

  return report;
};
