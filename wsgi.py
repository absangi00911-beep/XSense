"""
WSGI entry point for production deployments (Railway, Render, Heroku, etc.)
"""
import os
from app import create_app, db

app = create_app(os.getenv('FLASK_ENV', 'production'))

if __name__ == '__main__':
    app.run()
