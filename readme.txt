# 🛡️ API Guardian

API Guardian is a lightweight **API Security Scanner** built with Node.js and Express that detects the most common and dangerous API vulnerabilities based on OWASP API Security Top 10.

It is designed for developers, pentesters, and DevSecOps engineers who want a fast way to identify weak points in REST APIs.

---

## 🚀 Features

✅ Injection Vulnerability Scanner (SQL / NoSQL / Command)
✅ Security Header Scanner
✅ XSS Vulnerability Scanner
✅ Rate Limiting Scanner
✅ Authentication Weakness Checks
✅ CORS Misconfiguration Detection
✅ Sensitive Data Exposure Detection
✅ Structured Risk Reporting
✅ Safe & Non-destructive Testing

---

## 🧠 What API Guardian Detects

| Category      | Examples                              |
| ------------- | ------------------------------------- |
| Injection     | SQLi, NoSQLi, Command Injection       |
| Headers       | Missing CSP, HSTS, X-Frame-Options    |
| XSS           | Reflected & Stored Payload Reflection |
| Rate Limiting | Brute-force susceptibility            |
| Auth          | Weak or missing authentication        |
| CORS          | Wildcard origins                      |
| Leaks         | Sensitive headers & debug data        |

---

## 📦 Installation

```bash
# Clone the project
git clone https://github.com/yourusername/api-guardian.git

cd api-guardian

# Install dependencies
npm install
```

---

## ▶ Run the Scanner Engine

```bash
node src/server.js
```

Server will start at:

```
http://localhost:4000
```

---

## 🔍 How To Scan an API

### Endpoint

```
POST /scan
```

### Request Body Example

```json
{
  "url": "https://example.com/api/login",
  "method": "POST",
  "headers": {
    "Content-Type": "application/json"
  },
  "query": {},
  "body": {
    "username": "admin",
    "password": "123456"
  }
}
```

### Example CURL

```bash
curl -X POST http://localhost:4000/scan \
-H "Content-Type: application/json" \
-d '{
  "url": "http://localhost:5000/users",
  "method": "GET",
  "query": { "user": "admin" }
}'
```

---

## ✅ Sample Output

```json
{
  "target": "http://localhost:5000/users",
  "results": {
    "injectionScanner": {
      "name": "Injection Vulnerability Scanner",
      "severity": "CRITICAL",
      "issues": [
        "Possible SQL Injection detected"
      ]
    },
    "headerScanner": {
      "name": "Security Header Scanner",
      "severity": "HIGH",
      "issues": [
        "Missing security header: strict-transport-security"
      ]
    }
  }
}
```

---

## 🗂 Project Structure

```
src/
│
├── core/
│   ├── authScanner.js
│   ├── bolaScanner.js
│   └── corsScanner.js
│   └── dataExposureScanner.js
│   ├── headerScanner.js
│   ├── injectionScanner.js
│   ├── rateLimitScanner.js
│   └── xssScanner.js
│
├── engine/
│   └── scannerEngine.js
│
└── server.js
```

---

## 🔐 Severity Levels

| Level    | Meaning                     |
| -------- | --------------------------- |
| LOW      | Minor observations          |
| MEDIUM   | Security improvement needed |
| HIGH     | Dangerous vulnerability     |
| CRITICAL | Immediate risk              |


## 🧩 Upcoming Enhancements

* ✅ JWT Analyzer
* ✅ Token Security Scanner
* ✅ API Endpoint Discovery
* ✅ Automated Security Reports (PDF)
* ✅ Dashboard UI
* ✅ CLI Tool Version
* ✅ CI/CD Integration

---

## ⚠️ Ethical Usage

This tool must only be used on:

* APIs you own
* Systems you have permission to test
* Legal penetration testing environments

Unauthorized scanning is illegal.


## ⭐ Want to Contribute?

Feel free to fork and extend the scanner with new vulnerability modules.

PRs and suggestions are welcome!
