"""
Flask application factory and initialization
"""
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from config import config
import os

db = SQLAlchemy()
login_manager = LoginManager()

def create_app(env='development'):
    """Create and configure the Flask application"""
    app = Flask(__name__)
    app.config.from_object(config.get(env, config['default']))
    
    # Initialize extensions
    db.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = 'auth.login'
    
    # Create upload folder
    if not os.path.exists(app.config['UPLOAD_FOLDER']):
        os.makedirs(app.config['UPLOAD_FOLDER'])
    
    # Register blueprints - import here to avoid circular imports
    from app.routes.auth import auth_bp
    from app.routes.main import main_bp
    from app.routes.scanner import scanner_bp
    from app.routes.report import report_bp
    
    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(scanner_bp)
    app.register_blueprint(report_bp)
    
    # Import models after blueprints to register user_loader
    from app.models import User
    
    # Initialize database
    with app.app_context():
        db.create_all()

    # Template utility: map recommendation types to colors
    def get_type_color(rec_type):
        mapping = {
            'threat_pattern': '#dc3545',
            'scan_gap': '#28a745',
            'threat_frequency': '#ffc107',
            'alert_pattern': '#fd7e14',
            'custom_lists': '#007bff'
        }
        return mapping.get(rec_type, '#6c757d')

    app.add_template_global(get_type_color, name='get_type_color')
    
    return app
