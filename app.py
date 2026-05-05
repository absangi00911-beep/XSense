"""
Render / production entry point for XSense.
Render looks for `app` in app.py, index.py, server.py, or main.py.
"""
import os
from app import create_app

app = create_app(os.getenv("FLASK_ENV", "production"))

if __name__ == "__main__":
    app.run()