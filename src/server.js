const express = require("express");
const scanManager = require("./engine/scanManager");

const app = express();
app.use(express.json());

// Start a new scan
app.post("/scan", async (req, res) => {
  const { url, method = "GET", headers = {}, query = {}, body = {} } = req.body;

  if (!url) {
    return res.status(400).json({ error: "API url is required" });
  }

  try {
    const result = await scanManager.runScan({
      url,
      method,
      headers,
      query,
      body,
    });
    res.json(result);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Scan failed", details: err.message });
  }
});

// Health check
app.get("/", (req, res) => res.send("✅ API Sentinel Running"));

const PORT = 4000;
app.listen(PORT, () =>
  console.log(`API Sentinel running at http://localhost:${PORT}`)
);
