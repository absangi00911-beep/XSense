# Enhanced Intelligent Threat Detection System

A comprehensive web-based cybersecurity platform that integrates advanced threat detection across multiple vectors including URLs, files, emails, and QR codes.

## Features

### Core Detection Modules
- **URL Scanner**: Analyzes URLs for phishing, malware, and malicious content
- **File Scanner**: Detects malware in uploaded files using static and heuristic analysis
- **Email Analyzer**: Identifies phishing attempts and spam emails
- **QR Code Scanner**: Decodes and analyzes QR codes for embedded threats

### System Features
- **User Authentication**: Secure login with password hashing
- **Scan History**: Comprehensive database of all performed scans
- **Alert System**: Real-time notifications for detected threats
- **Custom Lists**: Personal whitelists and blacklists
- **Report Generation**: PDF, CSV, and JSON export formats
- **Analytics Dashboard**: Real-time threat statistics and trends
- **Responsive Design**: Works on desktop, tablet, and mobile devices

## Technology Stack

### Backend
- **Flask 3.0.0**: Python web framework
- **SQLAlchemy**: ORM for database management
- **SQLite**: Lightweight embedded database
- **Scikit-learn**: Machine learning for threat classification

### Frontend
- **HTML5**: Semantic markup
- **CSS3**: Responsive styling
- **JavaScript**: Dynamic interactions

### External Integrations
- **VirusTotal API**: Multi-engine malware scanning
- **AbuseIPDB API**: IP reputation checking
- **PhishTank Database**: Phishing URL verification

## Installation

### Prerequisites
- Python 3.8 or higher
- pip (Python package manager)
- Git

### Setup Instructions

1. **Clone the repository**
```bash
git clone <repository-url>
cd threat-detection-system
```

2. **Create virtual environment**
```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. **Install dependencies**
```bash
pip install -r requirements.txt
```

4. **Configure environment variables**
```bash
cp .env.example .env
# Edit .env with your API keys and configuration
```

5. **Initialize database**
```bash
python run.py
```

6. **Access the application**
Open your browser and navigate to `http://localhost:5000`

## Usage

### User Registration and Login
1. Create a new account or login with existing credentials
2. Access the dashboard to view statistics and recent scans

### Scanning URLs
1. Navigate to Scanner > URL Scanner
2. Enter the URL to analyze
3. View threat score and detected threats

### Scanning Files
1. Navigate to Scanner > File Scanner
2. Upload a file (max 50MB)
3. Wait for analysis to complete
4. Review the threat assessment

### Analyzing Emails
1. Navigate to Scanner > Email Analyzer
2. Paste email content
3. Get phishing and spam detection results

### Scanning QR Codes
1. Navigate to Scanner > QR Code Scanner
2. Upload QR code image
3. View decoded content and threat analysis

### Managing Custom Lists
1. Navigate to Scanner > Custom Lists
2. Add items to whitelist (trusted) or blacklist (blocked)
3. Items in lists bypass or automatically flag scans

### Generating Reports
1. Navigate to Reports
2. Select date range and format (PDF, CSV, JSON)
3. Download report

## Project Structure

```
threat-detection-system/
├── app/
│   ├── models/          # Database models
│   ├── routes/          # API endpoints
│   ├── scanners/        # Detection engines
│   │   ├── url_scanner.py
│   │   ├── file_scanner.py
│   │   ├── email_scanner.py
│   │   ├── qr_scanner.py
│   │   └── ml_detector.py
│   ├── static/          # CSS, JavaScript
│   ├── templates/       # HTML templates
│   └── utils/           # Utility functions
├── ml_models/           # Trained ML models
├── uploads/             # Temporary file storage
├── config.py            # Configuration settings
├── run.py               # Application entry point
└── requirements.txt     # Python dependencies
```

## Configuration

### Environment Variables

Create a `.env` file with the following variables:

```
FLASK_ENV=development
SECRET_KEY=your-secret-key-here
SQLALCHEMY_DATABASE_URI=sqlite:///threat_detection.db

# API Keys
VIRUSTOTAL_API_KEY=your-key
ABUSEIPDB_API_KEY=your-key
PHISHTANK_API_KEY=your-key

# Email Configuration
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=your-email@gmail.com
SMTP_PASSWORD=your-app-password

# Optional: Twilio SMS Alerts
TWILIO_ACCOUNT_SID=your-sid
TWILIO_AUTH_TOKEN=your-token
TWILIO_PHONE_NUMBER=+1234567890
```

## API Endpoints

### Authentication
- `POST /auth/register` - Register new user
- `POST /auth/login` - Login user
- `GET /auth/logout` - Logout user
- `GET /auth/profile` - Get user profile

### Scanning
- `POST /scanner/url` - Scan URL
- `POST /scanner/file` - Scan file
- `POST /scanner/email` - Analyze email
- `POST /scanner/qr` - Scan QR code

### History & Reports
- `GET /history` - Get scan history
- `GET /report` - Access reports page
- `POST /report/generate/pdf` - Generate PDF report
- `POST /report/generate/csv` - Generate CSV export
- `POST /report/generate/json` - Generate JSON export

### Alerts
- `GET /alerts` - Get user alerts
- `POST /alert/<id>/read` - Mark alert as read

## Database Schema

### Users Table
- id, username, email, password_hash, role, created_at, last_login

### Scans Table
- id, user_id, scan_type, target, threat_score, category, threats, details, created_at

### Alerts Table
- id, user_id, scan_id, alert_type, title, message, severity, read, created_at

### Custom Lists Table
- id, user_id, item_value, item_type, list_type, created_at

### Scheduled Scans Table
- id, user_id, scan_type, target, frequency, next_run, last_run, enabled, created_at

## Performance Metrics

### Target Performance
- URL Analysis: < 5 seconds
- File Scanning: < 30 seconds (50MB files)
- Email Analysis: < 3 seconds
- Dashboard Load: < 2 seconds

### Detection Accuracy
- URL Classification: ≥ 95%
- File Malware Detection: ≥ 93%
- Email Phishing Detection: ≥ 94%
- False Positive Rate: < 8%

## Security Features

- Password hashing with Werkzeug (scrypt algorithm)
- SQL injection prevention via parameterized queries
- CSRF protection on forms
- XSS protection through template escaping
- Secure file upload handling
- SSL/TLS encryption support
- Role-based access control

## Future Enhancements

- Mobile application (iOS/Android)
- Browser extension for real-time link checking
- Deep learning model integration (CNN, LSTM)
- Blockchain-based threat intelligence sharing
- Enterprise multi-tenant architecture
- SIEM system integration
- Automated threat response
- API access for third-party integrations

## Troubleshooting

### Database Issues
```bash
# Reset database
rm threat_detection.db
python run.py
```

### Port Already in Use
```bash
# Run on different port
python -c "from app import create_app; app = create_app(); app.run(port=5001)"
```

### Missing Dependencies
```bash
pip install --upgrade -r requirements.txt
```

## Contributing

Contributions are welcome! Please follow these guidelines:
1. Fork the repository
2. Create a feature branch
3. Commit changes with clear messages
4. Push to the branch
5. Submit a pull request

## License

This project is developed for educational purposes at The Islamia University of Bahawalpur.

## Authors

- **Rana Saadullah** - Backend Development, ML Models
- **Abdul Basit** - Frontend Development, UI/UX

## Contact & Support

For issues, questions, or suggestions, please open an issue on the repository or contact the development team.

---

**Note**: This is a demonstration/educational project. For production use, additional security hardening and compliance measures are recommended.
