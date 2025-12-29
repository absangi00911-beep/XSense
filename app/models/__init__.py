"""
Database models for the Threat Detection System
"""
from app import db, login_manager
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import json

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

class User(UserMixin, db.Model):
    """User model for authentication"""
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), default='user')  # user or admin
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime)
    is_active = db.Column(db.Boolean, default=True)
    
    # Relationships
    scans = db.relationship('Scan', backref='user', lazy=True, cascade='all, delete-orphan')
    alerts = db.relationship('Alert', backref='user', lazy=True, cascade='all, delete-orphan')
    custom_lists = db.relationship('CustomList', backref='user', lazy=True, cascade='all, delete-orphan')
    scheduled_scans = db.relationship('ScheduledScan', backref='user', lazy=True, cascade='all, delete-orphan')
    
    def set_password(self, password):
        """Hash and set password"""
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        """Check if provided password matches hash"""
        return check_password_hash(self.password_hash, password)
    
    def __repr__(self):
        return f'<User {self.username}>'

class Scan(db.Model):
    """Scan history model"""
    __tablename__ = 'scans'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    scan_type = db.Column(db.String(20), nullable=False)  # URL, File, Email, QR
    target = db.Column(db.String(500), nullable=False)
    threat_score = db.Column(db.Float, default=0.0)
    category = db.Column(db.String(50), default='Safe')  # Safe, Suspicious, Malicious
    threats = db.Column(db.Text)  # JSON array
    details = db.Column(db.Text)  # JSON object
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    
    # Relationships
    alerts = db.relationship('Alert', backref='scan', lazy=True, cascade='all, delete-orphan')
    
    def set_threats(self, threats_list):
        """Set threats as JSON"""
        self.threats = json.dumps(threats_list)
    
    def get_threats(self):
        """Get threats from JSON"""
        if self.threats:
            return json.loads(self.threats)
        return []
    
    def set_details(self, details_dict):
        """Set details as JSON"""
        self.details = json.dumps(details_dict)
    
    def get_details(self):
        """Get details from JSON"""
        if self.details:
            return json.loads(self.details)
        return {}
    
    def __repr__(self):
        return f'<Scan {self.scan_type} - {self.threat_score}>'

class Alert(db.Model):
    """Alert model"""
    __tablename__ = 'alerts'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=True)
    alert_type = db.Column(db.String(50), nullable=False)
    title = db.Column(db.String(200), nullable=False)
    message = db.Column(db.Text)
    severity = db.Column(db.String(20), default='medium')  # low, medium, high, critical
    read = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    
    def __repr__(self):
        return f'<Alert {self.title} - {self.severity}>'

class CustomList(db.Model):
    """Custom whitelist/blacklist model"""
    __tablename__ = 'custom_lists'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    item_value = db.Column(db.String(500), nullable=False)
    item_type = db.Column(db.String(50), default='URL')  # URL, Domain, Hash
    list_type = db.Column(db.String(50), default='whitelist')  # whitelist or blacklist
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    __table_args__ = (db.UniqueConstraint('user_id', 'item_value', 'list_type', name='unique_list_item'),)
    
    def __repr__(self):
        return f'<CustomList {self.item_value}>'

class ScheduledScan(db.Model):
    """Scheduled scan model"""
    __tablename__ = 'scheduled_scans'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    scan_type = db.Column(db.String(20), nullable=False)  # URL, File, Email
    target = db.Column(db.String(500), nullable=False)
    frequency = db.Column(db.String(50), default='daily')  # hourly, daily, weekly, monthly
    next_run = db.Column(db.DateTime)
    last_run = db.Column(db.DateTime)
    enabled = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    def __repr__(self):
        return f'<ScheduledScan {self.scan_type} - {self.frequency}>'

class ThreatIntelligence(db.Model):
    """Threat Intelligence Feed model"""
    __tablename__ = 'threat_intelligence'
    
    id = db.Column(db.Integer, primary_key=True)
    threat_type = db.Column(db.String(100), nullable=False)
    threat_value = db.Column(db.String(500), nullable=False)
    severity = db.Column(db.String(20), default='medium')
    source = db.Column(db.String(100))
    details = db.Column(db.Text)  # JSON
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    __table_args__ = (db.Index('idx_threat_value', 'threat_value'),)
    
    def __repr__(self):
        return f'<ThreatIntelligence {self.threat_type}>'
