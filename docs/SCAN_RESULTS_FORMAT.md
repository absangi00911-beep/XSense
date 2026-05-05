# XSense Scan Results Format

## Overview

XSense provides detailed, multi-dimensional threat assessment results with specific indicators, confidence scores, and severity levels. This document describes the structure of scan results from each scanner.

## Common Response Fields

All scanners return JSON responses with these core fields:

```json
{
  "threat_score": 0-100,           // Overall threat level (0=safe, 100=critical)
  "category": "Safe|Suspicious|Malicious",  // Threat classification
  "confidence": 0.0-0.99,          // Confidence in the assessment
  "threat_indicators": [],          // Detailed threat analysis array
  "details": {...}                  // Scanner-specific details
}
```

### Threat Categories

- **Safe (0-29)**: No significant threats detected
- **Suspicious (30-69)**: Anomalous patterns or moderate risk indicators
- **Malicious (70-100)**: Strong indicators of malicious activity

### Confidence Scoring

Confidence ranges from 0.0 (very uncertain) to 0.99 (very confident):
- **0.0-0.33**: Low confidence - limited indicators found
- **0.34-0.66**: Medium confidence - multiple indicators found
- **0.67-0.99**: High confidence - strong corroborating evidence

---

## URL Scanner Results

Analyzes URLs for phishing, malware hosting, and suspicious patterns.

### Response Structure

```json
{
  "threat_score": 55,
  "category": "Suspicious",
  "confidence": 0.55,
  "model_used": "ML Ensemble Model (99.99% accuracy)",
  "threat_breakdown": [
    {
      "type": "ML Analysis",
      "score": 55,
      "assessment": "Anomalous patterns detected"
    }
  ],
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
    "reputation": [
      {
        "indicator": "High-risk TLD detected: .tk",
        "value": ".tk",
        "risk": "Known for abuse and phishing campaigns",
        "severity": "High"
      }
    ]
  },
  "details": {
    "domain": "192.168.1.100",
    "path": "/admin/login",
    "scheme": "http",
    "threat_vector": "IP-based phishing"
  }
}
```

### Indicator Categories

#### Structural Indicators
- URL/domain length analysis
- IP address usage
- Double extensions
- Port analysis
- Subdomain depth

#### Behavioral Indicators
- Suspicious keywords (login, verify, account, etc.)
- URL shorteners
- Parameter analysis
- Obfuscation techniques

#### Reputation Indicators
- High-risk TLDs (.tk, .ml, etc.)
- Known malicious domains
- Phishing database matches

### Severity Levels

- **Critical**: Immediate threat (IP addresses, PE headers)
- **High**: Significant risk (HTTP protocol, suspicious keywords)
- **Medium**: Moderate concern (long URLs, non-standard ports)
- **Low**: Minor concern (domain length)
- **None**: No risk (verified safe domains)

---

## Email Scanner Results

Analyzes email content for phishing, spam, and social engineering attacks.

### Response Structure

```json
{
  "threat_score": 66,
  "category": "Suspicious",
  "confidence": 0.99,
  "threat_indicators": [
    {
      "type": "Phishing Indicators",
      "count": 5,
      "examples": [
        "verify your account",
        "unusual activity",
        "account will be closed"
      ],
      "severity": "High",
      "description": "Common phishing phrases detected in email content"
    },
    {
      "type": "Urgency Pressure",
      "count": 3,
      "examples": [
        "urgent",
        "immediately",
        "act now"
      ],
      "severity": "Medium",
      "description": "3 urgency words used to pressure recipient into action"
    }
  ],
  "analysis": {
    "phishing_phrases": [
      "verify your account",
      "unusual activity",
      "account will be closed",
      "verify your information",
      "act now"
    ],
    "urgency_indicators": [
      "urgent",
      "immediately",
      "immediate"
    ],
    "suspicious_urls": [
      {
        "url": "https://paypal-secure.update-confirm.tk/verify",
        "issue": "Mimics legitimate domain: paypal"
      }
    ],
    "spelling_quality": "Good",
    "sender_risks": []
  }
}
```

### Threat Indicator Types

- **Phishing Indicators**: Common phishing and credential harvesting phrases
- **Urgency Pressure**: Words creating artificial time pressure
- **Suspicious URLs**: URLs with domain mimicry or typosquatting
- **Sender Risks**: Spoofed or suspicious sender addresses
- **Encoding Issues**: HTML obfuscation or suspicious encoding

### Analysis Fields

- **phishing_phrases[]**: Exact phrases from phishing databases
- **urgency_indicators[]**: Words indicating pressure tactics
- **suspicious_urls[].url**: Detected suspicious URL
- **suspicious_urls[].issue**: Reason it's flagged (domain mimicry, typosquatting, etc.)
- **spelling_quality**: Assessment of spelling/grammar ("Excellent", "Good", "Poor")
- **sender_risks[]**: Issues with sender address or authentication

---

## File Scanner Results

Analyzes files for malware signatures, suspicious patterns, and behavioral indicators.

### Response Structure

```json
{
  "threat_score": 20,
  "category": "Safe",
  "confidence": 0.2,
  "threat_indicators": [
    {
      "type": "Double Extension Masking",
      "value": "malware.exe.txt",
      "severity": "Critical",
      "description": "File uses double extension to hide true file type - common malware technique"
    },
    {
      "type": "High Entropy",
      "value": 7.85,
      "severity": "High",
      "description": "High entropy suggests compression or encryption - possible packed malware"
    }
  ],
  "analysis": {
    "file_signature": {
      "type": "PE Executable",
      "magic_bytes": "MZ",
      "risk": "Executable code detected"
    },
    "risk_factors": [
      "Executable extension",
      "PE header detected"
    ],
    "malware_patterns": [
      "Registry manipulation patterns",
      "Process injection signatures"
    ],
    "behavioral_flags": [
      "Unusual memory allocation",
      "Suspicious API calls"
    ]
  },
  "details": {
    "filename": "malware.exe.txt",
    "file_size": 2048,
    "entropy": 7.85,
    "risk_level": "Medium"
  }
}
```

### Threat Indicator Types

- **Double Extension Masking**: Using multiple extensions to hide file type
- **PE Header Detected**: Executable code in non-executable file
- **High Entropy**: Compression/encryption suggesting packed malware
- **Suspicious Keywords**: Malware-related terms in filename
- **Executable in Archive**: Embedded executables in archives

### Analysis Fields

- **file_signature**: Magic bytes and file type detection
- **risk_factors**: Size, extension, and naming anomalies
- **malware_patterns**: Detected malware technique signatures
- **behavioral_flags**: Runtime behavior predictions

### Entropy Levels

- **< 4.0**: Very low entropy (text files)
- **4.0-6.0**: Normal entropy (uncompressed binaries)
- **6.0-7.0**: High entropy (compressed files, legitimate archives)
- **> 7.0**: Very high entropy (encrypted or packed malware)

---

## API Integration Examples

### Example 1: Malicious URL Detection

**Request:**
```bash
POST /api/scan/url
Content-Type: application/json

{
  "url": "http://192.168.1.100/admin/login"
}
```

**Response (200 OK):**
```json
{
  "threat_score": 55,
  "category": "Suspicious",
  "confidence": 0.55,
  "indicators": {
    "structural": [
      {
        "indicator": "IP address used instead of domain",
        "value": "192.168.1.100",
        "severity": "Critical"
      }
    ]
  }
}
```

### Example 2: Phishing Email Detection

**Request:**
```bash
POST /api/scan/email
Content-Type: application/json

{
  "email_content": "Click here to verify your PayPal account immediately..."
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
      "severity": "High"
    }
  ]
}
```

### Example 3: Malware File Detection

**Request:**
```bash
POST /api/scan/file
Content-Type: multipart/form-data

[Binary file upload]
```

**Response (200 OK):**
```json
{
  "threat_score": 75,
  "category": "Malicious",
  "confidence": 0.85,
  "threat_indicators": [
    {
      "type": "High Entropy",
      "value": 7.9,
      "severity": "Critical"
    }
  ]
}
```

---

## Error Responses

All errors return consistent error format:

```json
{
  "error": "Error description",
  "error_code": "INVALID_URL|FILE_NOT_FOUND|etc",
  "details": "Additional error context"
}
```

### Common Error Codes

- `INVALID_URL`: URL parsing failed
- `FILE_NOT_FOUND`: File does not exist
- `FILE_TOO_LARGE`: File exceeds size limit
- `INVALID_EMAIL`: Email format invalid
- `SCAN_TIMEOUT`: Scan exceeded time limit
- `MODEL_ERROR`: ML model evaluation failed

---

## Interpreting Results

### Safe (0-29)
- Low threat indicators
- Confidence typically 0.0-0.3
- Legitimate content patterns
- No malicious signatures detected

### Suspicious (30-69)
- Multiple risk indicators present
- Confidence typically 0.3-0.9
- Anomalous patterns detected
- Recommend user caution

### Malicious (70-100)
- Critical threat indicators present
- Confidence typically > 0.85
- Strong malware signatures
- Recommend blocking

### Using Confidence Scores

Confidence scores help distinguish between:
- **High confidence (>0.8)**: Reliable detection, take action
- **Medium confidence (0.4-0.8)**: Multiple indicators, verify manually
- **Low confidence (<0.4)**: Limited indicators, may be false positive

---

## Migration Guide (For API Consumers)

### Old Response Format
```json
{
  "threat_score": 50,
  "category": "Suspicious",
  "threats": ["Phishing URL"],
  "details": {...}
}
```

### New Response Format
```json
{
  "threat_score": 50,
  "category": "Suspicious",
  "confidence": 0.65,
  "threat_indicators": [
    {
      "type": "Phishing Indicators",
      "count": 5,
      "examples": [...],
      "severity": "High"
    }
  ],
  "details": {...}
}
```

### Key Changes

1. **Added `confidence`**: Use for filtering/weighting
2. **Replaced `threats` array**: Use structured `threat_indicators` instead
3. **Added `severity` levels**: Critical, High, Medium, Low, None
4. **Added `indicators` object**: (URL scanner) Categorized by type
5. **Added `analysis` breakdown**: (Email/File scanners) Detailed component analysis

---

## Performance Notes

- Average URL scan: 50-200ms (ML model) or 5-10ms (fallback)
- Average email scan: 10-50ms
- Average file scan: 50-500ms (depending on file size)
- Confidence calculation: Instantaneous, based on indicator count

---

## Version History

- **v2.0** (Current): Enhanced detailed indicators with confidence scoring
- **v1.0**: Basic threat score and category only
