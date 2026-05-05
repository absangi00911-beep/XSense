# Deployment Guide

This guide covers production deployment, monitoring, and operational procedures for XSense.

## Pre-Deployment Checklist

- [ ] All models verified and loaded
- [ ] Environment variables configured (`.env`)
- [ ] Models verified in `ml_models/` (16 models, ~3.1 GB)
- [ ] Database backups scheduled
- [ ] Logging configured (`logs/`)
- [ ] SSL/TLS certificates ready (if HTTPS required)

## Production Environment Setup

### 1. Secure Configuration

Create `.env` for production:

```
FLASK_ENV=production
FLASK_DEBUG=False
SECRET_KEY=your-long-random-secret-key-here
DATABASE_URL=sqlite:///production.db
MAX_UPLOAD_SIZE=52428800
LOG_LEVEL=INFO
```

Generate a strong `SECRET_KEY`:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

### 2. Install Production WSGI Server

Replace Flask's development server with Gunicorn (Unix) or Waitress (Windows):

**Windows (Waitress):**
```powershell
pip install waitress
waitress-serve --port=5000 --threads=4 run:app
```

**Linux/macOS (Gunicorn):**
```bash
pip install gunicorn
gunicorn -w 4 -b 0.0.0.0:5000 run:app
```

### 3. Reverse Proxy (Nginx)

Set up Nginx as a reverse proxy to handle SSL, compression, and load balancing:

**`/etc/nginx/sites-available/xsense`:**
```nginx
server {
    listen 80;
    server_name xsense.example.com;

    client_max_body_size 50M;

    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
    }
}
```

Enable the site:
```bash
sudo ln -s /etc/nginx/sites-available/xsense /etc/nginx/sites-enabled/
sudo nginx -t
sudo systemctl restart nginx
```

### 4. SSL/TLS (Let's Encrypt)

```bash
sudo apt install certbot python3-certbot-nginx
sudo certbot certonly --standalone -d xsense.example.com
```

Update Nginx config with SSL:
```nginx
listen 443 ssl;
ssl_certificate /etc/letsencrypt/live/xsense.example.com/fullchain.pem;
ssl_certificate_key /etc/letsencrypt/live/xsense.example.com/privkey.pem;
```

### 5. Systemd Service (Linux)

Create `/etc/systemd/system/xsense.service`:

```ini
[Unit]
Description=XSense Threat Detection System
After=network.target

[Service]
Type=notify
User=www-data
WorkingDirectory=/opt/xsense
ExecStart=/opt/xsense/venv/bin/gunicorn -w 4 -b 127.0.0.1:5000 run:app
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl enable xsense
sudo systemctl start xsense
sudo systemctl status xsense
```

## Database Management

### Initialize Production Database

```powershell
python
>>> from app import create_app
>>> app = create_app('production')
>>> with app.app_context():
...     from app.models import db
...     db.create_all()
>>> exit()
```

### Backup Strategy

**Daily backup (Linux cron):**
```bash
0 2 * * * tar -czf /backups/xsense-$(date +\%Y\%m\%d).tar.gz /opt/xsense/instance/
```

**Restore from backup:**
```bash
tar -xzf xsense-20260113.tar.gz -C /opt/xsense/
```

## Monitoring & Logging

### Log Locations

- **Application**: `logs/app.log`
- **Errors**: `logs/errors.log`
- **Access**: `logs/access.log` (via Nginx)

### Log Level Configuration

In `config.py`:
```python
LOG_LEVEL = 'INFO'  # or DEBUG, WARNING, ERROR
```

### Health Check Endpoint

Periodically check system health:

```bash
curl http://xsense.example.com/api/stats
```

Expected response:
```json
{
  "model_status": {
    "url_scanner": "healthy",
    "email_scanner": "healthy",
    "file_scanner": "healthy",
    "qr_scanner": "healthy"
  }
}
```

### Alerting (Example with Prometheus)

Monitor key metrics:
- Model load time
- Scan latency (p95, p99)
- Error rate
- Uptime

## Performance Tuning

### 1. Model Caching

Models are loaded into memory on startup. Verify this occurs:

```powershell
# Check startup time
time python run.py
```

Target: <5 seconds startup time

### 2. Database Indexes

Add indexes to `app/models/db.py` for frequent queries:

```python
class Scan(db.Model):
    id = db.Column(db.Integer, primary_key=True, index=True)
    created_at = db.Column(db.DateTime, index=True)  # For quick date filtering
```

### 3. Scan Batching

For batch scans via API, group requests:

```python
scans = [url1, url2, url3, ...]
results = []
for url in scans:
    # Process in parallel if needed
    results.append(scan_url(url))
```

### 4. Cache Layer (Redis)

For frequently scanned URLs, cache results:

```python
import redis

cache = redis.Redis(host='localhost', port=6379, db=0)

# Check cache before scanning
cached = cache.get(f"scan:{url}")
if cached:
    return json.loads(cached)

# Scan and cache result
result = scan_url(url)
cache.setex(f"scan:{url}", 3600, json.dumps(result))  # 1 hour TTL
return result
```

## Model Updates

### Retraining Workflow

1. Collect new threat samples
2. Prepare training dataset
3. Run training script:
   ```powershell
   python step4_hyperparameter_optimization.py
   ```
4. Verify accuracy on test set
5. Replace models in `ml_models/optimized/`
6. Test integration
7. Deploy to production

### Zero-Downtime Deployment

1. Load new models into a secondary process
2. Verify new models pass validation
3. Switch traffic to new process
4. Shut down old process

## Rollback Procedure

If new models perform poorly:

1. Restore previous models from backup:
   ```bash
   cp -r ml_models.backup/* ml_models/
   ```
2. Restart application:
   ```bash
   sudo systemctl restart xsense
   ```
3. Verify health check passes
4. Investigate issue and retrain

## Security Best Practices

1. **Keep dependencies updated**:
   ```powershell
   pip install --upgrade -r requirements.txt
   ```

2. **Enable firewall rules**:
   - Allow port 443 (HTTPS) only
   - Restrict port 5000 (internal only) via firewall

3. **Rotate logs**:
   ```bash
   logrotate -f /etc/logrotate.d/xsense
   ```

4. **Audit access**:
   - Monitor login attempts
   - Review scan history regularly

5. **Database encryption**:
   - Use encrypted filesystem for `instance/` and `logs/`

## Disaster Recovery

### Backup Retention

- Daily backups: 7 days
- Weekly backups: 4 weeks
- Monthly backups: 1 year

### RTO & RPO Targets

- **RTO** (Recovery Time Objective): <1 hour
- **RPO** (Recovery Point Objective): <1 hour (daily backups)

### Recovery Steps

1. Restore database from latest backup
2. Restore `ml_models/` from backup
3. Restart application
4. Validate all scanners operational
5. Verify no data loss

## Support & Troubleshooting

### Check Application Status

```bash
sudo systemctl status xsense
sudo journalctl -u xsense -n 50  # Last 50 log entries
```

### Restart Application

```bash
sudo systemctl restart xsense
```

### Clear Cache & Restart

```bash
rm -rf /tmp/xsense_cache
sudo systemctl restart xsense
```

### Monitor Resource Usage

```bash
# Check CPU and memory
top -p $(pgrep -f "gunicorn.*xsense")

# Check disk usage
du -sh /opt/xsense
```

---

For development setup, see [GETTING_STARTED.md](GETTING_STARTED.md).
For system architecture, see [ARCHITECTURE.md](ARCHITECTURE.md).
