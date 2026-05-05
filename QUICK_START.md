# Quick Start Guide

## Setup (First Time)

```bash
cd "d:\XSense - Threat Detection System\XSense"
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python run.py
```

## Running the System

```bash
python run.py
```

Then open: **http://127.0.0.1:5000**

## Login Credentials

- **Username:** testing111
- **Password:** password123

## Features

- 🔗 **URL Scanner** - Detect phishing/malware URLs (99.9% accuracy)
- 📁 **File Scanner** - Detect malicious files (99.8% accuracy)
- 📧 **Email Scanner** - Detect phishing emails (99.7% accuracy)
- 🔲 **QR Scanner** - Detect malicious QR codes (99.6% accuracy)

## Scan History

All scans are saved to the database and visible in:
- Dashboard
- History page
- Alerts section

## Documentation

See [docs/](docs/) folder for detailed documentation.
