# XSense — File and Link Threat Detection System

A production-ready threat detection platform that combines machine learning and heuristic analysis to identify malicious files and URLs with advanced security scanning.

**Status:** Production ready (99.99% model accuracy) — January 13, 2026

## Quick Start

```powershell
cd "d:\XSense - Threat Detection System\XSense"
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python run.py
```

Open browser: http://127.0.0.1:5000

## Documentation

| Document | Purpose |
|----------|---------|
| [docs/README.md](docs/README.md) | Documentation overview |
| [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) | Installation and first run |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design and components |
| [docs/API_REFERENCE.md](docs/API_REFERENCE.md) | REST API endpoints and examples |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Production deployment guide |

## Key Features

- **4 threat scanners**: URL, Email, File, QR code analysis
- **Multi-model ensemble**: 16 models across 4 tiers with intelligent fallback
- **99.99% accuracy**: Optimized via GridSearchCV on 40K+ samples
- **REST API + Web UI**: Flask-based dashboard and programmatic access
- **Production-focused**: Logging, monitoring, and operational guides included

## Project Structure

```
XSense/
├── app/                    # Flask application and scanners
├── ml_models/              # 16 trained ML models (4 tiers)
├── datasets/               # Training data (~40K samples)
├── docs/                   # Documentation (see above)
├── logs/                   # Runtime logs
├── config.py               # Configuration
├── requirements.txt        # Python dependencies
└── run.py                  # Application entry point
```

## For Your Role

**Operators / DevOps:** Start with [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)

**Developers:** Start with [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

**API consumers:** Start with [docs/API_REFERENCE.md](docs/API_REFERENCE.md)

**New to the project:** Start with [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md)

## Support

- Check the relevant guide in `docs/`
- Review logs in `logs/` for runtime details
- Open an issue for bugs or feature requests

---

*For production status and final metrics, see `PROJECT_COMPLETION_SUMMARY.txt`.*
