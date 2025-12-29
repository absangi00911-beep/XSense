# Quick Reference Guide

## 📋 Project Files at a Glance

### Configuration & Setup
- `config.py` - Flask configuration (dev/prod)
- `.env.example` - Environment variables template
- `requirements.txt` - Python dependencies
- `setup.py` - Initialization script
- `run.py` - Application entry point

### Core Application
- `app/__init__.py` - Flask app factory
- `app/models/__init__.py` - Database models (6 tables)
- `app/routes/` - API endpoints (23+)
  - `auth.py` - Authentication
  - `main.py` - Dashboard
  - `scanner.py` - All scanners
  - `report.py` - Reports
- `app/scanners/` - Detection engines
  - `url_scanner.py` - URL analysis
  - `file_scanner.py` - Malware detection
  - `email_scanner.py` - Phishing detection
  - `qr_scanner.py` - QR code analysis
  - `ml_detector.py` - ML classification

### Frontend
- `app/templates/` - 14 HTML templates
- `app/static/css/style.css` - Styling
- `app/static/js/main.js` - JavaScript

### Utilities
- `app/utils/report_generator.py` - PDF/CSV/JSON
- `uploads/` - Temporary file storage
- `ml_models/` - ML model storage

### Documentation
- `README.md` - User guide & setup
- `STARTUP_GUIDE.md` - Deployment guide
- `DEVELOPMENT_NOTES.md` - Architecture docs
- `PROJECT_SUMMARY.md` - Project overview

---

## 🚀 Quick Start Commands

```bash
# 1. Create virtual environment
python -m venv venv
venv\Scripts\activate  # Windows
source venv/bin/activate  # Linux/Mac

# 2. Install dependencies
pip install -r requirements.txt

# 3. Setup database and demo user
python setup.py

# 4. Run application
python run.py

# 5. Open in browser
# http://localhost:5000
```

---

## 👤 Demo Account

**Username**: demo  
**Password**: demo123

---

## 🔐 Environment Variables

### Minimal Setup (no APIs)
```
FLASK_ENV=development
SECRET_KEY=dev-key-change-in-production
```

### With APIs (Optional)
```
VIRUSTOTAL_API_KEY=your-key
ABUSEIPDB_API_KEY=your-key
PHISHTANK_API_KEY=your-key
```

---

## 📊 Database Tables

| Table | Purpose | Records |
|-------|---------|---------|
| users | Accounts | 1+ |
| scans | Scan history | Unlimited |
| alerts | Notifications | Unlimited |
| custom_lists | Whitelist/blacklist | Per user |
| scheduled_scans | Auto scans | Per user |
| threat_intelligence | Threat feed | Unlimited |

---

## 🎯 Scanner Modules

### URL Scanner
- Static feature analysis
- VirusTotal integration
- AbuseIPDB integration
- PhishTank database
- WHOIS domain analysis

### File Scanner
- Hash calculation (MD5, SHA1, SHA256)
- Entropy calculation
- PE file analysis
- String detection
- ML malware detection

### Email Analyzer
- Phishing phrase detection
- URL extraction and analysis
- Spelling error detection
- Urgency indicator scanning
- Attachment mention detection

### QR Code Scanner
- QR decoding
- URL extraction
- Automatic URL analysis
- Content type detection

---

## 📈 Threat Scoring

```
Safe:        0-39   (Green)
Suspicious:  40-69  (Yellow)
Malicious:   70-100 (Red)
```

---

## 🔗 Key API Endpoints

### Authentication
- `POST /auth/register` - Create account
- `POST /auth/login` - Login
- `GET /auth/logout` - Logout

### Scanning
- `POST /scanner/url` - Scan URL
- `POST /scanner/file` - Scan file
- `POST /scanner/email` - Analyze email
- `POST /scanner/qr` - Scan QR code

### Reports
- `POST /report/generate/pdf` - PDF export
- `POST /report/generate/csv` - CSV export
- `POST /report/generate/json` - JSON export

### History
- `GET /history` - View scans
- `GET /alerts` - View alerts
- `GET /dashboard` - View stats

---

## 🛠️ Common Tasks

### Add Admin User
```python
from app import create_app, db
from app.models import User

app = create_app()
with app.app_context():
    admin = User(username='admin', email='admin@example.com', role='admin')
    admin.set_password('admin123')
    db.session.add(admin)
    db.session.commit()
```

### Reset Database
```bash
# Delete database and recreate
rm threat_detection.db
python setup.py
```

### Change Port
Edit `run.py`:
```python
if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=8000)  # Change 5000 to 8000
```

### Enable HTTPS
Use reverse proxy (Nginx) or:
```python
from flask_talisman import Talisman
Talisman(app)
```

---

## 📱 Features Overview

✅ User Authentication
✅ URL Scanner with threat intelligence
✅ File malware detection
✅ Email phishing detection
✅ QR code analysis
✅ Alert notifications
✅ Scan history
✅ Custom whitelist/blacklist
✅ Report generation (PDF/CSV/JSON)
✅ Real-time dashboard
✅ Analytics & statistics
✅ Responsive design

---

## 🔒 Security Checklist

- [x] Password hashing
- [x] SQL injection prevention
- [x] XSS protection
- [x] CSRF protection
- [x] Secure file upload
- [x] Input validation
- [x] Session management
- [x] Role-based access

---

## 📊 Performance Targets

| Operation | Target Time |
|-----------|------------|
| URL Scan | < 5 seconds |
| File Scan | < 30 seconds |
| Email Analysis | < 3 seconds |
| Dashboard Load | < 2 seconds |

---

## 🐳 Docker Quick Start

```bash
# Build image
docker build -t threat-detection .

# Run container
docker run -p 5000:5000 -e FLASK_ENV=production threat-detection
```

---

## 📞 Support

- **Documentation**: See README.md
- **Setup Issues**: See STARTUP_GUIDE.md
- **Development**: See DEVELOPMENT_NOTES.md

---

## 📝 File Sizes

```
Code Files:        ~35 KB
Templates:         ~40 KB
Static (CSS/JS):   ~8 KB
Config Files:      ~3 KB
Documentation:     ~50 KB
```

---

## 🎓 Learning Resources

### Flask
- https://flask.palletsprojects.com/

### SQLAlchemy
- https://www.sqlalchemy.org/

### Cybersecurity
- OWASP: https://owasp.org/
- Threat Intel: https://virustotal.com/

---

## ✨ Next Steps

1. **Install** - Follow Quick Start
2. **Demo** - Use demo account to explore
3. **Configure** - Add your API keys in .env
4. **Deploy** - Follow STARTUP_GUIDE.md
5. **Customize** - Edit templates/scanners as needed

---

**Version**: 1.0.0  
**Last Updated**: January 1, 2025  
**Status**: Production Ready ✅
