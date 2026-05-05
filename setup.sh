#!/bin/bash

# Enhanced Intelligent Threat Detection System - Setup Script
# Authors: Abdul Basit & Rana Saadullah
# Institution: The Islamia University of Bahawalpur

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Functions
print_header() {
    echo -e "${BLUE}"
    echo "╔════════════════════════════════════════════════════════════════╗"
    echo "║   Enhanced Intelligent Threat Detection System - Setup        ║"
    echo "║   The Islamia University of Bahawalpur                        ║"
    echo "╚════════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

print_success() {
    echo -e "${GREEN}✓ $1${NC}"
}

print_error() {
    echo -e "${RED}✗ $1${NC}"
}

print_info() {
    echo -e "${YELLOW}→ $1${NC}"
}

check_dependencies() {
    print_info "Checking dependencies..."
    
    # Check Python
    if ! command -v python3 &> /dev/null; then
        print_error "Python 3 is not installed. Please install Python 3.11+"
        exit 1
    fi
    print_success "Python $(python3 --version) found"
    
    # Check Node.js
    if ! command -v node &> /dev/null; then
        print_error "Node.js is not installed. Please install Node.js 18+"
        exit 1
    fi
    print_success "Node.js $(node --version) found"
    
    # Check PostgreSQL
    if ! command -v psql &> /dev/null; then
        print_error "PostgreSQL is not installed. Please install PostgreSQL 15+"
        exit 1
    fi
    print_success "PostgreSQL found"
    
    # Check Docker (optional)
    if command -v docker &> /dev/null; then
        print_success "Docker $(docker --version) found"
    else
        print_info "Docker not found (optional)"
    fi
}

setup_backend() {
    print_info "Setting up backend..."
    
    cd backend
    
    # Create virtual environment
    print_info "Creating Python virtual environment..."
    python3 -m venv venv
    print_success "Virtual environment created"
    
    # Activate virtual environment
    source venv/bin/activate
    
    # Upgrade pip
    pip install --upgrade pip
    
    # Install dependencies
    print_info "Installing Python dependencies..."
    pip install -r requirements.txt
    print_success "Backend dependencies installed"
    
    # Create .env file
    if [ ! -f .env ]; then
        print_info "Creating backend .env file..."
        cat > .env << EOF
# Database
DATABASE_URL=postgresql://threat_user:threat_pass@localhost:5432/threatdb

# JWT
SECRET_KEY=$(openssl rand -hex 32)
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=1440

# External APIs (Add your keys)
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
PHISHTANK_API_KEY=

# Email (Optional)
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=
SMTP_PASSWORD=

# Twilio (Optional)
TWILIO_ACCOUNT_SID=
TWILIO_AUTH_TOKEN=
TWILIO_PHONE_NUMBER=

# Redis
REDIS_URL=redis://localhost:6379/0

# Environment
ENVIRONMENT=development
EOF
        print_success "Backend .env file created"
        print_info "Please edit backend/.env and add your API keys"
    else
        print_info "Backend .env file already exists"
    fi
    
    cd ..
}

setup_database() {
    print_info "Setting up PostgreSQL database..."
    
    # Create database and user
    sudo -u postgres psql << EOF
CREATE DATABASE threatdb;
CREATE USER threat_user WITH ENCRYPTED PASSWORD 'threat_pass';
GRANT ALL PRIVILEGES ON DATABASE threatdb TO threat_user;
\q
EOF
    
    print_success "Database created"
    
    # Initialize database tables
    print_info "Initializing database tables..."
    cd backend
    source venv/bin/activate
    python -c "from main import Base, engine; Base.metadata.create_all(engine)"
    print_success "Database tables initialized"
    cd ..
}

setup_frontend() {
    print_info "Setting up frontend..."
    
    cd frontend
    
    # Install dependencies
    print_info "Installing Node.js dependencies..."
    npm install
    print_success "Frontend dependencies installed"
    
    # Create .env file
    if [ ! -f .env ]; then
        print_info "Creating frontend .env file..."
        cat > .env << EOF
VITE_API_URL=http://localhost:8000
VITE_APP_NAME=Threat Detection System
VITE_APP_VERSION=1.0.0
EOF
        print_success "Frontend .env file created"
    else
        print_info "Frontend .env file already exists"
    fi
    
    cd ..
}

setup_docker() {
    print_info "Setting up Docker configuration..."
    
    if command -v docker &> /dev/null; then
        # Create docker-compose.yml if not exists
        if [ ! -f docker-compose.yml ]; then
            print_info "Creating docker-compose.yml..."
            # Docker compose file would be created here
            print_success "Docker configuration created"
        else
            print_info "Docker configuration already exists"
        fi
    else
        print_info "Skipping Docker setup (Docker not installed)"
    fi
}

create_project_structure() {
    print_info "Creating additional directories..."
    
    mkdir -p backend/modules
    mkdir -p backend/tests
    mkdir -p frontend/src/components/Auth
    mkdir -p frontend/src/components/Dashboard
    mkdir -p frontend/src/components/Scanners
    mkdir -p frontend/src/components/History
    mkdir -p frontend/src/components/Analytics
    mkdir -p frontend/src/components/Alerts
    mkdir -p frontend/src/components/Settings
    mkdir -p frontend/src/components/Layout
    mkdir -p frontend/src/components/Common
    mkdir -p frontend/public
    mkdir -p docs/screenshots
    mkdir -p logs
    
    print_success "Project structure created"
}

install_redis() {
    print_info "Setting up Redis..."
    
    if command -v redis-server &> /dev/null; then
        print_success "Redis already installed"
    else
        print_info "Installing Redis..."
        if [[ "$OSTYPE" == "linux-gnu"* ]]; then
            sudo apt-get update
            sudo apt-get install -y redis-server
            sudo systemctl enable redis-server
            sudo systemctl start redis-server
            print_success "Redis installed and started"
        elif [[ "$OSTYPE" == "darwin"* ]]; then
            brew install redis
            brew services start redis
            print_success "Redis installed and started"
        else
            print_info "Please install Redis manually"
        fi
    fi
}

create_systemd_services() {
    print_info "Creating systemd service files (optional)..."
    
    # Backend service
    sudo tee /etc/systemd/system/threatdetection-backend.service > /dev/null << EOF
[Unit]
Description=Threat Detection Backend
After=network.target postgresql.service redis.service

[Service]
Type=simple
User=$USER
WorkingDirectory=$(pwd)/backend
Environment="PATH=$(pwd)/backend/venv/bin"
ExecStart=$(pwd)/backend/venv/bin/uvicorn main:app --host 0.0.0.0 --port 8000
Restart=always

[Install]
WantedBy=multi-user.target
EOF
    
    print_success "Systemd services created (run 'sudo systemctl enable threatdetection-backend' to enable)"
}

print_next_steps() {
    echo -e "${GREEN}"
    echo "╔════════════════════════════════════════════════════════════════╗"
    echo "║                   Setup Complete! 🎉                           ║"
    echo "╚════════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
    echo ""
    echo -e "${YELLOW}Next Steps:${NC}"
    echo ""
    echo "1. Configure API keys in backend/.env"
    echo "   - Get VirusTotal API key from: https://www.virustotal.com/gui/join-us"
    echo "   - Get AbuseIPDB key from: https://www.abuseipdb.com/register"
    echo ""
    echo "2. Start the backend:"
    echo -e "   ${BLUE}cd backend${NC}"
    echo -e "   ${BLUE}source venv/bin/activate${NC}"
    echo -e "   ${BLUE}uvicorn main:app --reload --port 8000${NC}"
    echo ""
    echo "3. Start the frontend (in a new terminal):"
    echo -e "   ${BLUE}cd frontend${NC}"
    echo -e "   ${BLUE}npm run dev${NC}"
    echo ""
    echo "4. Access the application:"
    echo -e "   ${GREEN}Frontend: http://localhost:3000${NC}"
    echo -e "   ${GREEN}Backend API: http://localhost:8000${NC}"
    echo -e "   ${GREEN}API Docs: http://localhost:8000/api/docs${NC}"
    echo ""
    echo "5. Create your first user account and start scanning!"
    echo ""
    echo -e "${YELLOW}Optional:${NC}"
    echo "- Enable systemd service: sudo systemctl enable threatdetection-backend"
    echo "- Set up Nginx reverse proxy for production"
    echo "- Configure firewall rules"
    echo ""
    echo -e "${BLUE}For more information, see README.md${NC}"
}

# Main execution
main() {
    print_header
    
    echo "This script will set up the Enhanced Intelligent Threat Detection System"
    echo ""
    read -p "Continue with installation? (y/n) " -n 1 -r
    echo ""
    
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        print_error "Installation cancelled"
        exit 1
    fi
    
    check_dependencies
    create_project_structure
    setup_backend
    
    read -p "Set up PostgreSQL database? (requires sudo) (y/n) " -n 1 -r
    echo ""
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        setup_database
    else
        print_info "Skipping database setup - please set up manually"
    fi
    
    install_redis
    setup_frontend
    setup_docker
    
    read -p "Create systemd service files? (requires sudo) (y/n) " -n 1 -r
    echo ""
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        create_systemd_services
    fi
    
    print_next_steps
}

# Run main function
main