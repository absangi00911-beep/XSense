# System Architecture

This document describes the high-level architecture, components, and data flow of XSense.

## Overview

XSense is a modular threat detection system built on Flask. It combines multiple ML models with heuristic analysis to classify threats across four vectors: URLs, emails, files, and QR codes.

```
┌─────────────────────────────────────────┐
│         Web Interface (Flask)            │
│  Dashboard | Scanners | Reports | Auth  │
└──────────────┬──────────────────────────┘
               │
       ┌───────┴────────┐
       │                │
   ┌───▼────┐    ┌─────▼──────┐
   │ Routes │    │  Static &  │
   │        │    │ Templates  │
   └───┬────┘    └────────────┘
       │
   ┌───▼────────────────────────────┐
   │    Scanner Modules             │
   │  ├─ URL Scanner (ML)           │
   │  ├─ Email Scanner (ML)         │
   │  ├─ File Scanner (ML)          │
   │  ├─ QR Scanner (ML)            │
   │  └─ Heuristic Rules            │
   └───┬────────────────────────────┘
       │
   ┌───▼────────────────────────────┐
   │   ML Models (Tier-based)       │
   │  Tier 1: Optimized (100%)      │
   │  Tier 2: Multiplatform (75%)   │
   │  Tier 3: Combined (100%)       │
   │  Tier 4: Fallback (85%)        │
   └───┬────────────────────────────┘
       │
   ┌───▼────────────────────────────┐
   │    Utilities                   │
   │  ├─ Feature Extraction         │
   │  ├─ Report Generation          │
   │  └─ Recommendation Engine      │
   └────────────────────────────────┘
```

## Core Components

### 1. Flask Application (`app/`)
- **Main entry**: `run.py` — Starts the web server
- **Routes** (`app/routes/`):
  - `auth.py` — User login/logout
  - `main.py` — Dashboard and home pages
  - `scanner.py` — Scan endpoints
  - `report.py` — Report generation
- **Templates** (`app/templates/`):
  - `base.html` — Page layout
  - `dashboard.html` — Main dashboard
  - `scanner/` — Scanner pages
  - `auth/` — Login/register pages
  - `report/` — Report templates
- **Static assets** (`app/static/`):
  - `css/style.css` — Styling
  - `js/main.js` — Frontend logic

### 2. Scanner Modules (`app/scanners/`)
Each scanner has two variants:
- **Heuristic version** (e.g., `url_scanner.py`) — Rule-based detection
- **ML version** (e.g., `url_scanner_ml.py`) — Machine learning model

**Scanners provided:**
- `URLScanner` / `URLScannerML` — Malicious URL detection
- `EmailScanner` / `EmailScannerML` — Phishing/spam detection
- `FileScanner` / `FileScannerML` — Malware detection
- `QRScanner` / `QRScannerML` — Malicious QR codes

**Model Loading** (`model_loader.py`):
- Implements tier-based fallback strategy
- Tries Tier 1 (optimized) first, falls back to Tier 2, 3, 4 on failure
- Loads all 16 models on startup

### 3. Machine Learning Models (`ml_models/`)

**Tier 1 (Active — Optimized):**
- `url_scanner_optimized.pkl` — 100% accuracy
- `email_scanner_optimized.pkl` — 100% accuracy
- `file_scanner_optimized.pkl` — 100% accuracy
- `qr_scanner_optimized.pkl` — 99.95% accuracy

**Tier 2 (Backup — Multiplatform):**
- Trained on 5 data sources (Kaggle, UCI, Roboflow, AWS, HuggingFace)
- Handles cross-domain generalization

**Tier 3 (Backup — Combined):**
- Merged Kaggle + HuggingFace datasets
- High accuracy on known patterns

**Tier 4 (Emergency Fallback):**
- Original base models
- Community-vetted, stable

### 4. Training Data (`datasets/`)

**Available datasets:**
- `large_url_training_10k.csv` — 10K URL samples
- `large_email_training_10k.csv` — 10K email samples
- `large_file_training_10k.csv` — 10K file samples
- `large_qr_training_10k.csv` — 10K QR samples

**Composition:**
- Total: ~40K+ samples
- Classes: Benign vs. Malicious
- Train/test split: 80/20

### 5. Utilities (`app/utils/`)
- `report_generator.py` — Creates PDF/HTML scan reports
- `recommendation_engine.py` — Threat remediation suggestions

## Data Flow

### 1. URL Scan Flow
```
User Input URL
       │
       ▼
Heuristic checks (protocol, length, pattern matching)
       │
       ├─ Pass → Score: 0-30 (Low risk)
       │
       ├─ Fail → Route to ML model
       │
       ▼
ML Model (Tier 1 optimized)
       │
       ├─ Success → Return prediction + confidence
       │
       └─ Failure → Fallback to Tier 2, 3, 4
       │
       ▼
Combine scores (heuristic + ML)
       │
       ▼
Generate report + recommendations
       │
       ▼
Display to user
```

### 2. Email Scan Flow
1. Parse email headers and content
2. Extract features: sender, subject, links, attachments
3. Run heuristic checks (known spam patterns)
4. Query ML model for phishing probability
5. Combine scores and return threat classification

### 3. File Scan Flow
1. Extract file metadata (size, type, entropy)
2. Heuristic analysis (known malware signatures)
3. ML model classification (binary/executable patterns)
4. Return risk score and recommendations

### 4. QR Scan Flow
1. Decode QR code to URL
2. Route to URL scanner pipeline
3. Return decoded target and threat assessment

## Configuration

**Core settings** (`config.py`):
- `DEBUG` — Enable/disable debug mode
- `TESTING` — Enable test mode
- `MAX_UPLOAD_SIZE` — File upload limit
- `DATABASE_URL` — SQLite database location

**Environment variables** (`.env`):
- `FLASK_ENV` — `development` or `production`
- `FLASK_DEBUG` — `True` or `False`
- `SECRET_KEY` — Session encryption key

## Model Selection Strategy

The system uses a **tier-based fallback** approach:

1. **Tier 1 (Optimized)** — GridSearchCV-tuned models (Step 4), 100% accuracy on test set
2. **Tier 2 (Multiplatform)** — Cross-domain models (Step 3), 75% accuracy
3. **Tier 3 (Combined)** — Kaggle + HuggingFace merge (Step 2), 100% accuracy on test set
4. **Tier 4 (Fallback)** — Original models (Step 1), ~85% accuracy

If any model fails to load or throws an error, the system automatically tries the next tier.

## Key Design Decisions

1. **Ensemble voting**: Multiple models vote on classification for robustness
2. **Heuristic + ML hybrid**: Rules catch obvious threats; ML handles edge cases
3. **Fallback chain**: Graceful degradation if models fail
4. **Feature extraction**: 34+ features per URL for comprehensive analysis
5. **Modular scanners**: Each threat type has independent detection logic
6. **Stateless API**: REST endpoints don't require session state (except auth)

## Scalability Considerations

**Current bottlenecks:**
- Model loading time (~2-3 seconds at startup)
- ML inference latency (~100-200ms per scan)
- Single-process Flask development server

**For production scale-up:**
1. Use a WSGI server (Gunicorn, uWSGI)
2. Load balancer (Nginx) for multiple processes
3. Cache frequent results (Redis)
4. Async task queue (Celery) for slow operations
5. Database optimization (indexes on scan history)

## Monitoring & Logging

- **Application logs**: `logs/app.log`
- **Error logs**: `logs/errors.log`
- **Scan history**: SQLite database (configurable)
- **Metrics**: Available via dashboard or API

---

For API details, see [API_REFERENCE.md](API_REFERENCE.md).
For deployment instructions, see [DEPLOYMENT.md](DEPLOYMENT.md).
