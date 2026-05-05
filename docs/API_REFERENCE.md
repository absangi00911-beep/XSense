# API Reference

XSense provides REST endpoints for integration with external systems. All endpoints require authentication via session cookies (web dashboard) or bearer tokens (programmatic access).

**See [SCAN_RESULTS_FORMAT.md](SCAN_RESULTS_FORMAT.md) for detailed documentation on response structure and threat indicators.**

## Base URL

```
http://127.0.0.1:5000/api
```

## Authentication

Authentication is handled via Flask session cookies. For API access, include cookies from a prior login:

```powershell
curl -b cookies.txt http://127.0.0.1:5000/api/scan/url
```

## Endpoints

### URL Scan

**POST** `/api/scan/url`

Analyze a URL for malicious intent, phishing, and other threats.

**Request:**
```json
{
  "url": "https://example.com/page",
  "check_reputation": true
}
```

**Response (200 OK):**
```json
{
  "threat_score": 55,
  "category": "Suspicious",
  "confidence": 0.55,
  "model_used": "ML Ensemble Model (99.99% accuracy)",
  "indicators": {
    "structural": [
      {
        "indicator": "IP address used instead of domain",
        "value": "192.168.1.100",
        "risk": "Legitimate sites rarely use IP addresses",
        "severity": "Critical"
      }
    ],
    "behavioral": [
      {
        "indicator": "Suspicious keywords detected",
        "value": "login, verify, account",
        "risk": "Often used in phishing and credential harvesting",
        "severity": "Medium"
      }
    ],
    "reputation": []
  },
  "details": {
    "domain": "192.168.1.100",
    "path": "/admin/login",
    "scheme": "http",
    "threat_vector": "IP-based phishing"
  },
  "timestamp": "2026-01-13T10:30:00Z"
}
```

**Response (400 Bad Request):**
```json
{
  "error": "Invalid URL format",
  "error_code": "INVALID_URL"
}
}
```

**Threat Categories:**
- `Safe` — Score 0-30
- `Suspicious` — Score 31-70
- `Malicious` — Score 71-100

---

### Email Scan

**POST** `/api/scan/email`

Analyze email content for phishing, spam, and social engineering.

**Request:**
```json
{
  "subject": "Verify Your Account",
  "from": "no-reply@example.com",
  "body": "Click here to verify your PayPal account immediately...",
  "headers": {}
}
```

**Response (200 OK):**
```json
{
  "threat_score": 66,
  "category": "Suspicious",
  "confidence": 0.99,
  "threat_indicators": [
    {
      "type": "Phishing Indicators",
      "count": 5,
      "examples": ["verify your account", "unusual activity", "account will be closed"],
      "severity": "High",
      "description": "Common phishing phrases detected in email content"
    },
    {
      "type": "Urgency Pressure",
      "count": 3,
      "examples": ["urgent", "immediately", "act now"],
      "severity": "Medium",
      "description": "3 urgency words used to pressure recipient"
    }
  ],
  "analysis": {
    "phishing_phrases": ["verify your account", "unusual activity", "account will be closed"],
    "urgency_indicators": ["urgent", "immediately", "act now"],
    "suspicious_urls": [
      {
        "url": "https://paypal-secure.update-confirm.tk/verify",
        "issue": "Mimics legitimate domain: paypal"
      }
    ],
    "spelling_quality": "Good",
    "sender_risks": []
  },
  "timestamp": "2026-01-13T10:30:00Z"
}
```

---

### File Scan

**POST** `/api/scan/file`

Analyze file for malware, suspicious patterns, and behavioral indicators.

**Request:**
```
Content-Type: multipart/form-data

file: [binary file data]
```

**Response (200 OK):**
```json
{
  "filename": "document.exe",
  "file_size": 102400,
  "threat_score": 75,
  "category": "Malicious",
  "confidence": 0.85,
  "threat_indicators": [
    {
      "type": "High Entropy",
      "value": 7.9,
      "severity": "Critical",
      "description": "High entropy suggests compression or encryption - possible packed malware"
    },
    {
      "type": "Executable Extension",
      "value": ".exe",
      "severity": "High",
      "description": "Direct executable file - high risk if from untrusted source"
    }
  ],
  "analysis": {
    "file_signature": {
      "type": "PE Executable",
      "magic_bytes": "MZ",
      "risk": "Executable code detected"
    },
    "risk_factors": ["Executable extension", "PE header detected"],
    "malware_patterns": ["Registry manipulation patterns"],
    "behavioral_flags": ["Unusual memory allocation"]
  },
  "timestamp": "2026-01-13T10:30:00Z"
}
```

**Limits:**
- Max file size: 50 MB (configurable in `config.py`)
- Supported types: `.pdf`, `.doc`, `.exe`, `.zip`, etc.

---

### QR Code Scan

**POST** `/api/scan/qr`

Decode and analyze a QR code.

**Request:**
```json
{
  "qr_image_url": "https://example.com/qr.png",
  "or_raw_text": "https://phishing-site.com"
}
```

**Response (200 OK):**
```json
{
  "decoded_url": "https://example.com",
  "threat_score": 10,
  "category": "Safe",
  "threats": [],
  "ml_score": 5,
  "confidence": 0.99,
  "timestamp": "2026-01-13T10:30:00Z"
}
```

---

### Dashboard Stats

**GET** `/api/stats`

Retrieve scan statistics and system health.

**Response (200 OK):**
```json
{
  "total_scans": 1523,
  "scans_today": 45,
  "threats_detected": 312,
  "avg_threat_score": 22.5,
  "model_status": {
    "url_scanner": "healthy",
    "email_scanner": "healthy",
    "file_scanner": "healthy",
    "qr_scanner": "healthy"
  },
  "uptime_seconds": 86400
}
```

---

### Scan History

**GET** `/api/scans?limit=50&offset=0`

Retrieve recent scans.

**Response (200 OK):**
```json
{
  "scans": [
    {
      "id": 1,
      "type": "url",
      "input": "https://example.com",
      "threat_score": 25,
      "category": "Suspicious",
      "timestamp": "2026-01-13T10:30:00Z"
    }
  ],
  "total": 1523,
  "limit": 50,
  "offset": 0
}
```

---

## Error Codes

| Code | Meaning |
|------|---------|
| `200` | Success |
| `400` | Bad request (invalid input) |
| `401` | Unauthorized (not logged in) |
| `403` | Forbidden (insufficient permissions) |
| `500` | Server error (internal fault) |

**Error response format:**
```json
{
  "error": "Description of the error",
  "code": "ERROR_CODE"
}
```

---

## Rate Limiting

- No rate limiting in development mode
- Production deployments should implement rate limiting (e.g., 100 scans/minute per user)

---

## Examples

### Python

```python
import requests

session = requests.Session()

# Login
session.post('http://127.0.0.1:5000/api/auth/login', json={
    'username': 'admin',
    'password': 'password'
})

# Scan URL
response = session.post('http://127.0.0.1:5000/api/scan/url', json={
    'url': 'https://example.com'
})

print(response.json())
```

### cURL

```bash
# Login
curl -c cookies.txt \
  -X POST http://127.0.0.1:5000/api/auth/login \
  -d '{"username":"admin","password":"password"}' \
  -H "Content-Type: application/json"

# Scan URL
curl -b cookies.txt \
  -X POST http://127.0.0.1:5000/api/scan/url \
  -d '{"url":"https://example.com"}' \
  -H "Content-Type: application/json"
```

---

*For web UI guide, see [GETTING_STARTED.md](GETTING_STARTED.md).*
