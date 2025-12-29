# Startup Guide - Enhanced Intelligent Threat Detection System

## Quick Start (Development)

### 1. Prerequisites Check
- Python 3.8+ installed: `python --version`
- pip installed: `pip --version`
- Git installed (optional): `git --version`

### 2. Clone or Download the Project
```bash
# If using Git
git clone <repository-url>
cd threat-detection-system

# Or extract the downloaded archive
```

### 3. Create Virtual Environment
```bash
# Windows
python -m venv venv
venv\Scripts\activate

# Linux/Mac
python3 -m venv venv
source venv/bin/activate
```

### 4. Install Dependencies
```bash
pip install -r requirements.txt
```

### 5. Configure Environment
```bash
# Copy example env file
cp .env.example .env  # Linux/Mac
copy .env.example .env  # Windows

# Edit .env with your configuration (optional for demo)
# Key settings:
# - VIRUSTOTAL_API_KEY: Get from https://www.virustotal.com/
# - ABUSEIPDB_API_KEY: Get from https://www.abuseipdb.com/
# - Other API keys as needed
```

### 6. Initialize Database and Demo User
```bash
python setup.py
```

This will:
- Create `.env` file (if not exists)
- Initialize SQLite database
- Create uploads directory
- Create demo user (credentials: demo/demo123)

### 7. Run the Application
```bash
python run.py
```

### 8. Access the Application
- Open browser: `http://localhost:5000`
- Login with demo credentials or register new account
- Start scanning URLs, files, emails, and QR codes

---

## Features Overview

### Dashboard
- View overall threat statistics
- See recent scans
- Quick access to all scanners

### URL Scanner
- Enter any URL to check for threats
- Real-time threat scoring
- Integrates with VirusTotal, PhishTank, AbuseIPDB

### File Scanner
- Upload files (up to 50MB)
- Detects malware using static analysis
- Shows detailed threat breakdown

### Email Analyzer
- Paste email content
- Identifies phishing attempts
- Flags suspicious phrases and patterns

### QR Code Scanner
- Upload QR code image
- Decodes content
- Analyzes embedded URLs

### History & Reports
- View all previous scans
- Filter by type, date, threat level
- Export as PDF, CSV, or JSON

### Custom Lists
- Create whitelist (trusted items)
- Create blacklist (blocked items)
- Automatically bypass or flag items

### Alerts
- Real-time threat notifications
- Severity-based categorization
- Mark as read/unread

---

## Production Deployment

### 1. Security Hardening

Update `config.py`:
```python
# Change to production config
app = create_app('production')

# Set secure flags
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Strict'

# Set proper SECRET_KEY
SECRET_KEY = os.urandom(24)  # Generate secure key
```

### 2. Database Upgrade (PostgreSQL)

For production, use PostgreSQL instead of SQLite:

```bash
pip install psycopg2-binary
```

Update `.env`:
```
SQLALCHEMY_DATABASE_URI=postgresql://user:password@localhost/threat_detection
```

### 3. Web Server Setup

Use Gunicorn for WSGI:
```bash
pip install gunicorn
gunicorn -w 4 -b 0.0.0.0:5000 run:app
```

### 4. Reverse Proxy (Nginx)

Create `/etc/nginx/sites-available/threat-detection`:
```nginx
server {
    listen 80;
    server_name your-domain.com;
    
    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

### 5. SSL/TLS Certificate

Use Let's Encrypt:
```bash
certbot certonly --standalone -d your-domain.com
```

Update Nginx configuration to use HTTPS.

### 6. Systemd Service

Create `/etc/systemd/system/threat-detection.service`:
```ini
[Unit]
Description=Enhanced Threat Detection System
After=network.target

[Service]
Type=notify
User=www-data
WorkingDirectory=/var/www/threat-detection-system
ExecStart=/var/www/threat-detection-system/venv/bin/gunicorn \
          -w 4 -b 127.0.0.1:5000 run:app
Restart=always

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable threat-detection
sudo systemctl start threat-detection
```

### 7. Docker Deployment

Create `Dockerfile`:
```dockerfile
FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .
RUN mkdir -p uploads

EXPOSE 5000
CMD ["python", "run.py"]
```

Build and run:
```bash
docker build -t threat-detection .
docker run -p 5000:5000 -e FLASK_ENV=production threat-detection
```

---

## Environment Variables

### Required
```
FLASK_ENV=development|production
SECRET_KEY=your-random-secret-key
SQLALCHEMY_DATABASE_URI=sqlite:///threat_detection.db
```

### Optional (API Keys)
```
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
PHISHTANK_API_KEY=
```

### Optional (Email)
```
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=your-email@gmail.com
SMTP_PASSWORD=your-app-password
```

### Optional (SMS Alerts)
```
TWILIO_ACCOUNT_SID=
TWILIO_AUTH_TOKEN=
TWILIO_PHONE_NUMBER=
```

---

## Troubleshooting

### Issue: Module not found errors
**Solution:**
```bash
# Reinstall dependencies
pip install --upgrade -r requirements.txt

# Or recreate virtual environment
deactivate
rm -rf venv/  # or rmdir /s venv on Windows
python -m venv venv
venv\Scripts\activate  # or source venv/bin/activate
pip install -r requirements.txt
```

### Issue: Port 5000 already in use
**Solution:**
```bash
# Change port in run.py
# Or kill existing process
lsof -i :5000  # Find process
kill -9 <PID>  # Kill process
```

### Issue: Database locked
**Solution:**
```bash
# Backup and delete database
mv threat_detection.db threat_detection.db.bak
python setup.py  # Recreate database
```

### Issue: API rate limiting
**Solution:**
- Get API keys with higher rate limits
- Implement caching for API responses
- Use local threat intelligence database

---

## Performance Optimization

### 1. Enable Caching
```python
from flask_caching import Cache

cache = Cache(app, config={'CACHE_TYPE': 'simple'})

@app.route('/statistics')
@cache.cached(timeout=300)
def statistics():
    # Expensive operation
    pass
```

### 2. Database Indexing
```python
# Already optimized in models
# Add more indexes as needed
__table_args__ = (
    db.Index('idx_user_created', 'user_id', 'created_at'),
)
```

### 3. Async Tasks
```bash
pip install celery redis

# Run worker
celery -A app.tasks worker --loglevel=info
```

---

## Backup & Recovery

### Backup Database
```bash
# SQLite
cp threat_detection.db threat_detection.db.backup

# PostgreSQL
pg_dump threat_detection > backup.sql
```

### Restore Database
```bash
# SQLite
cp threat_detection.db.backup threat_detection.db

# PostgreSQL
psql threat_detection < backup.sql
```

---

## Support & Contact

- **Issues**: Create GitHub issue or contact team
- **Documentation**: See README.md for detailed information
- **Updates**: Check for latest version regularly

---

## Version Information

- Flask: 3.0.0
- Python: 3.8+
- SQLite/PostgreSQL
- Release: 2025

---

Happy Scanning! 🛡️
