const axios = require("axios");

function mutateId(url) {
  // Replace numeric IDs with another number
  return url.replace(/\/(\d+)/g, (_, id) => `/${parseInt(id) + 1}`);
}

module.exports = async function bolaScanner({ url, method, headers, query, body }) {
  const report = {
    name: "BOLA - Broken Object Level Authorization",
    severity: "LOW",
    issues: [],
  };

  try {
    const original = await axios({
      url,
      method,
      headers,
      params: query,
      data: body,
      validateStatus: () => true,
    });

    const mutatedUrl = mutateId(url);

    if (mutatedUrl === url) {
      report.issues.push("No numeric ID found to test BOLA");
      return report;
    }

    const injected = await axios({
      url: mutatedUrl,
      method,
      headers,
      params: query,
      data: body,
      validateStatus: () => true,
    });

    if (
      original.status === 200 &&
      injected.status === 200 &&
      JSON.stringify(original.data) !== JSON.stringify(injected.data)
    ) {
      report.issues.push(
        "Possible BOLA: Modified resource ID returned another object's data"
      );
      report.severity = "CRITICAL";
    } else {
      report.issues.push("No BOLA vulnerability detected");
    }
  } catch (error) {
    report.issues.push("BOLA scanner failed: " + error.message);
  }

  return report;
};
