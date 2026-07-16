"""
Custom security middleware for the application.

Provides request logging and custom security header utilities.
Most headers (CSP, HSTS, X-Frame-Options) are managed by Flask-Talisman
in the app factory, but additional custom security checks can be added here.
"""

from flask import request
import time
from app.security.audit import log_audit


def setup_security_middleware(app):
    """Register custom security middlewares on the Flask app."""

    @app.before_request
    def log_request_info():
        """Log incoming request metadata for audit purposes."""
        # Store start time on request context to measure response duration
        request._start_time = time.time()


    @app.after_request
    def add_custom_security_headers(response):
        """Add custom security headers to all HTTP responses."""
        # Prevent caching of sensitive pages
        if request.path.startswith(("/dashboard", "/notes", "/auth", "/api")):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"

        # Explicitly configure permissions policy to limit access to browser features
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"

        # Log request completion time if start time is tracked
        if hasattr(request, "_start_time"):
            duration = time.time() - request._start_time
            # For highly sensitive paths, log slow queries or access times
            if duration > 1.0:
                log_audit(
                    action="SLOW_REQUEST",
                    user_id=None,
                    ip_address=request.remote_addr,
                    details=f"Path: {request.path} took {duration:.2f}s"
                )

        return response
