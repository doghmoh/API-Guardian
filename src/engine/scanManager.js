const authScanner = require("../core/authScanner");
const bolaScanner = require("../core/bolaScanner");
const rateLimitScanner = require("../core/rateLimitScanner");
const injectionScanner = require("../core/injectionScanner");
const headerScanner = require("../core/headerScanner");
const corsScanner = require("../core/corsScanner");
const xssScanner = require("../core/xssScanner");
const dataExposureScanner = require("../core/dataExposureScanner");

async function runScan({ url, method, headers, query, body }) {
  const results = [];

  // Run each module
  results.push(await authScanner({ url, method, headers, query, body }));
  results.push(await bolaScanner({ url, method, headers, query, body }));
  results.push(await rateLimitScanner({ url, method, headers, query, body }));
  results.push(await injectionScanner({ url, method, headers, query, body }));
  results.push(await headerScanner({ url, method, headers, query, body }));
  results.push(await corsScanner({ url, method, headers, query, body }));
  results.push(await xssScanner({ url, method, headers, query, body }));
  results.push(await dataExposureScanner({ url, method, headers, query, body }));

  // Calculate overall risk (simple example)
  const critical = results.filter(r => r.severity === "CRITICAL").length;
  const high = results.filter(r => r.severity === "HIGH").length;

  let overallRisk = "LOW";
  if (critical > 0) overallRisk = "CRITICAL";
  else if (high > 0) overallRisk = "HIGH";

  return {
    target: url,
    overallRisk,
    results
  };
}

module.exports = { runScan };
