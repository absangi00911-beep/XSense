# Getting Started with XSense

This guide walks you through setting up and running the XSense threat detection system on your local machine.

## Prerequisites

- Windows 10+ or Linux/macOS with Python 3.9+
- pip (Python package manager)
- ~4 GB disk space (for models and datasets)
- 2 GB RAM (recommended)

## Installation (5 minutes)

### 1. Navigate to project directory

```powershell
cd "d:\XSense - Threat Detection System\XSense"
```

### 2. Create and activate virtual environment

**Windows:**
```powershell
python -m venv venv
venv\Scripts\activate
```

**Linux/macOS:**
```bash
python -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```powershell
pip install -r requirements.txt
```

### 4. Run the application

```powershell
python run.py
```

You should see:
```
* Running on http://127.0.0.1:5000
```

### 5. Open in browser

Visit: http://127.0.0.1:5000

**Default credentials:**
- Username: `admin`
- Password: `password`

## First Steps

1. **Dashboard** — View scan history and system status
2. **Scanner → URL Scanner** — Paste a URL to scan it
3. **Scanner → File Scanner** — Upload a file for analysis
4. **Reports** — Generate scan reports

## Troubleshooting

### Port 5000 already in use
Change the port in `config.py`:
```python
app.run(host='127.0.0.1', port=5001)
```

### Models not loading
Verify `ml_models/` directory exists and contains `.pkl` files:
```powershell
ls ml_models/
```

### Missing dependencies
Reinstall requirements:
```powershell
pip install --upgrade -r requirements.txt
```

## Next Steps

- Read [ARCHITECTURE.md](ARCHITECTURE.md) to understand the system design
- Review [API_REFERENCE.md](API_REFERENCE.md) for REST endpoints
- See [DEPLOYMENT.md](DEPLOYMENT.md) for production setup

---

*Questions? Check logs in `logs/` or open an issue.*
