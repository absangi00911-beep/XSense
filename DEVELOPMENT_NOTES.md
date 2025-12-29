# Development Notes

## Project Overview

**Enhanced Intelligent Threat Detection System** is a comprehensive web-based cybersecurity platform designed to detect and analyze threats across multiple vectors (URLs, files, emails, QR codes).

**Developed by:** Rana Saadullah & Abdul Basit  
**Institution:** The Islamia University of Bahawalpur  
**Year:** 2025

## Architecture Overview

```
User Interface Layer (HTML/CSS/JavaScript)
              ↓
Application Logic Layer (Flask)
              ↓
Detection Engines (URL, File, Email, QR)
              ↓
External APIs (VirusTotal, AbuseIPDB, PhishTank)
              ↓
Machine Learning Models (Random Forest)
              ↓
Database Layer (SQLite/PostgreSQL)
```

## Key Components

### 1. Scanners (`app/scanners/`)
- **url_scanner.py**: URL analysis using static features and threat intelligence
- **file_scanner.py**: Malware detection via entropy and heuristics
- **email_scanner.py**: Phishing detection using content analysis
- **qr_scanner.py**: QR code decoding and URL analysis
- **ml_detector.py**: Machine learning-based classification

### 2. Models (`app/models/__init__.py`)
Database models for:
- User (authentication)
- Scan (scan history)
- Alert (notifications)
- CustomList (whitelist/blacklist)
- ScheduledScan (automation)
- ThreatIntelligence (feed)

### 3. Routes (`app/routes/`)
- **auth.py**: User registration, login, profile
- **main.py**: Dashboard, history, alerts
- **scanner.py**: All scanning endpoints
- **report.py**: Report generation

### 4. Templates (`app/templates/`)
- **base.html**: Master template
- **index.html**: Landing page
- **Dashboard, History, Alerts, Reports**: Core pages
- **Scanner pages**: URL, File, Email, QR scanners

### 5. Utilities (`app/utils/`)
- **report_generator.py**: PDF, CSV, JSON report generation

## Threat Scoring Algorithm

### URL Threat Score (0-100)

```
Static Analysis (0-60):
  - URL Length > 75: +10
  - Domain Length > 30: +10
  - IP Address Usage: +25
  - Suspicious TLD (.tk, .ml, etc): +15
  - Non-HTTPS: +15
  - Non-Standard Port: +15
  - URL Shortener: +10
  - Suspicious Keywords: +5
  - Deep Subdomain: +10

External Intelligence (0-40):
  - VirusTotal Detection: +40
  - IP Reputation (AbuseIPDB): +30
  - PhishTank Match: +20

Final Score = min(Static + External, 100)
```

### File Threat Score (0-100)

```
Static Analysis (0-50):
  - Dangerous Extension: +15
  - Double Extension: +20
  - File Size Anomaly: +10
  - Suspicious Filename: +15
  - High Entropy (>7.5): +20

ML Detection (0-50):
  - Random Forest Prediction: 0-50

Final Score = min(Static + ML, 100)
```

### Email Threat Score (0-100)

```
Content Analysis (0-100):
  - Phishing Phrases: +10 per occurrence (max 30)
  - Urgency Indicators: +5 per occurrence (max 15)
  - Suspicious URLs: +5 per URL
  - Attachment Mention: +10
  - Spelling Errors: +2 per error (max 15)
  - Suspicious Domain: +10 per occurrence
  - No-Reply Sender: +10

Final Score = min(Total, 100)
```

## Database Design

### Schema Relationships

```
User (1) --→ (Many) Scan
     (1) --→ (Many) Alert
     (1) --→ (Many) CustomList
     (1) --→ (Many) ScheduledScan

Scan (1) --→ (Many) Alert
```

## API Response Format

### Scan Response
```json
{
  "scan_id": 1,
  "threat_score": 45.5,
  "category": "Suspicious",
  "threats": ["Detected phishing phrase", "Suspicious URL"],
  "details": {
    "domain": "example.com",
    "hashes": {
      "md5": "...",
      "sha1": "...",
      "sha256": "..."
    }
  }
}
```

### Report Format
```json
{
  "metadata": {
    "generated": "2025-01-01T12:00:00",
    "total_scans": 100,
    "safe_count": 80,
    "suspicious_count": 15,
    "malicious_count": 5
  },
  "scans": [
    {
      "id": 1,
      "scan_type": "URL",
      "threat_score": 25.0,
      "category": "Safe",
      "created_at": "2025-01-01T10:00:00"
    }
  ]
}
```

## Security Considerations

### Password Security
- **Algorithm**: Werkzeug PBKDF2 (default, scrypt available)
- **Hashing**: Salted and iterated 100,000+ times
- **Comparison**: Constant-time to prevent timing attacks

### SQL Injection Prevention
- **Method**: SQLAlchemy ORM with parameterized queries
- **Additional**: Input validation and type checking

### XSS Prevention
- **Method**: Jinja2 template auto-escaping
- **Additional**: Content Security Policy headers (future)

### CSRF Protection
- **Method**: Flask-WTF CSRF tokens on all forms
- **Scope**: All POST/PUT/DELETE endpoints

### File Upload Security
- **Validation**: MIME type checking
- **Isolation**: Temporary storage with random names
- **Cleanup**: Immediate deletion after scanning

## Performance Optimization Tips

### 1. Database Queries
```python
# Good: Use eager loading
scans = Scan.query.options(
    db.joinedload(Scan.user)
).all()

# Bad: N+1 queries
for scan in scans:
    print(scan.user.username)
```

### 2. Caching
```python
from functools import lru_cache

@lru_cache(maxsize=128)
def calculate_threat_score(features):
    # Expensive calculation
    pass
```

### 3. Pagination
```python
# Always paginate large result sets
scans = Scan.query.paginate(page=1, per_page=20)
```

## Testing Guidelines

### Unit Tests
```python
def test_url_scanner():
    result = url_scanner.scan('https://example.com')
    assert 'threat_score' in result
    assert 'category' in result
```

### Integration Tests
```python
def test_scan_workflow():
    # Register user
    # Login
    # Scan URL
    # Check database
```

### Manual Testing
1. Register new account
2. Test each scanner module
3. Verify database storage
4. Check report generation
5. Test custom lists

## Deployment Checklist

- [ ] Update SECRET_KEY in production config
- [ ] Set FLASK_ENV=production
- [ ] Configure HTTPS/SSL
- [ ] Set up database backups
- [ ] Configure logging
- [ ] Set up monitoring
- [ ] Configure firewall rules
- [ ] Update API key limits (rate limiting)
- [ ] Test all scanners
- [ ] Verify email configuration
- [ ] Load test the application
- [ ] Security audit

## Future Enhancements

### Short-term (1-3 months)
- [ ] Mobile app (React Native)
- [ ] Browser extension
- [ ] Real-time dashboard updates (WebSockets)
- [ ] Advanced analytics with graphs
- [ ] Multi-language support

### Medium-term (3-6 months)
- [ ] Deep learning models (CNN, LSTM)
- [ ] Blockchain threat intelligence
- [ ] API for third-party integration
- [ ] Enterprise features (multi-tenant)
- [ ] SIEM integration

### Long-term (6+ months)
- [ ] Automated response capabilities
- [ ] Machine learning model marketplace
- [ ] Distributed scanning network
- [ ] Compliance framework mapping (ISO, NIST)
- [ ] Threat actor profiling

## Common Issues & Solutions

### Issue: Slow scans
**Solution**: 
- Enable caching for external API calls
- Use async tasks for long operations
- Optimize database queries with indexing

### Issue: High false positives
**Solution**:
- Retrain ML models with more diverse data
- Adjust threat score thresholds
- Implement user feedback loop

### Issue: API rate limiting
**Solution**:
- Get premium API keys with higher limits
- Implement local threat database
- Cache frequently checked items

## Code Style Guidelines

### Python PEP 8
```python
# Good
def calculate_threat_score(features):
    """Calculate threat score from features."""
    return sum(features) / len(features)

# Bad
def calc_threat(f):
    return sum(f)/len(f)
```

### Docstrings
```python
def scan_url(url):
    """Scan URL for threats.
    
    Args:
        url (str): URL to scan
        
    Returns:
        dict: Threat analysis result with score and category
    """
```

### Comments
- Explain WHY, not WHAT
- Keep comments up-to-date
- Remove commented-out code

## Version History

### v1.0.0 (2025-01-01)
- Initial release
- Core scanners (URL, File, Email, QR)
- User authentication
- Report generation
- Alert system
- Custom lists

## References

- Flask Documentation: https://flask.palletsprojects.com/
- SQLAlchemy ORM: https://www.sqlalchemy.org/
- Scikit-learn: https://scikit-learn.org/
- OWASP Security Guidelines: https://owasp.org/

---

**Last Updated:** 2025-01-01  
**Maintainer:** Development Team
