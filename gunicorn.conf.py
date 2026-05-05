"""
Gunicorn configuration file
Read at runtime, allowing environment variables to be properly resolved
Optimized for Railway free tier with limited memory
"""
import os

# Server socket
bind = f"0.0.0.0:{os.getenv('PORT', 5000)}"

# Worker processes - minimal for free tier
# Railway free tier has limited memory, use only 1-2 workers
workers = int(os.getenv('GUNICORN_WORKERS', 1))
worker_class = "sync"
threads = int(os.getenv('GUNICORN_THREADS', 1))

# Timeouts and keepalive
timeout = int(os.getenv('GUNICORN_TIMEOUT', 120))
keepalive = 5

# Logging
accesslog = "-"
errorlog = "-"
loglevel = "info"

# Process naming
proc_name = "xsense"

# Reload on code changes (development only)
reload = os.getenv('FLASK_ENV', 'production') == 'development'
