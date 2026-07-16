"""
Flask Application Factory.

Creates and configures the Flask app with all extensions, blueprints,
error handlers, and security middleware.
"""

import os

from flask import Flask, render_template

from .config import config_map
from .extensions import (
    db, migrate, bcrypt, login_manager, jwt, csrf, limiter, jwt_blocklist,
)


def create_app(config_name=None):
    """
    Application factory — creates a fully configured Flask instance.

    Args:
        config_name: One of 'development', 'testing', 'production'.
                     Falls back to FLASK_ENV or 'development'.
    """
    if config_name is None:
        config_name = os.environ.get("FLASK_ENV", "development")

    app = Flask(__name__)
    app.config.from_object(config_map.get(config_name, config_map["development"]))

    # ─── Initialize Extensions ────────────────────────────────────────
    db.init_app(app)
    migrate.init_app(app, db)
    bcrypt.init_app(app)
    login_manager.init_app(app)
    jwt.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    # Flask-Talisman — security headers
    # Imported here to keep it optional (avoids issues in testing)
    if not app.config.get("TESTING"):
        from flask_talisman import Talisman

        Talisman(
            app,
            force_https=False,  # Set True in production with a reverse proxy
            content_security_policy={
                "default-src": "'self'",
                "style-src": [
                    "'self'",
                    "'unsafe-inline'",
                    "https://fonts.googleapis.com",
                ],
                "font-src": ["'self'", "https://fonts.gstatic.com"],
                "script-src": ["'self'", "'unsafe-inline'"],
                "img-src": ["'self'", "data:", "https:"],
            },
            session_cookie_secure=app.config.get("SESSION_COOKIE_SECURE", False),
            session_cookie_http_only=True,
        )

    # ─── OAuth Registration ───────────────────────────────────────────
    if app.config.get("GITHUB_CLIENT_ID"):
        from authlib.integrations.flask_client import OAuth

        oauth = OAuth(app)
        oauth.register(
            name="github",
            client_id=app.config["GITHUB_CLIENT_ID"],
            client_secret=app.config["GITHUB_CLIENT_SECRET"],
            access_token_url="https://github.com/login/oauth/access_token",
            authorize_url="https://github.com/login/oauth/authorize",
            api_base_url="https://api.github.com/",
            client_kwargs={"scope": "user:email"},
        )
        app.extensions["oauth"] = oauth

    # ─── JWT Callbacks ────────────────────────────────────────────────
    @jwt.token_in_blocklist_loader
    def check_if_token_revoked(_jwt_header, jwt_payload):
        """Check if a JWT has been revoked (logout, etc.)."""
        jti = jwt_payload["jti"]
        return jti in jwt_blocklist

    @jwt.revoked_token_loader
    def revoked_token_callback(_jwt_header, _jwt_payload):
        return {"message": "Token has been revoked. Please log in again."}, 401

    @jwt.expired_token_loader
    def expired_token_callback(_jwt_header, _jwt_payload):
        return {"message": "Token has expired. Please refresh or log in again."}, 401

    # ─── User Loader ──────────────────────────────────────────────────
    @login_manager.user_loader
    def load_user(user_id):
        from .models import User
        return User.query.get(int(user_id))

    # ─── Register Blueprints ─────────────────────────────────────────
    from .auth import auth_bp
    from .main import main_bp
    from .api import api_bp

    app.register_blueprint(auth_bp, url_prefix="/auth")
    app.register_blueprint(main_bp)
    app.register_blueprint(api_bp, url_prefix="/api")

    # Exempt the API blueprint from CSRF (uses JWT instead)
    csrf.exempt(api_bp)

    # ─── Register Custom Security Middleware ──────────────────────────
    from .security.middleware import setup_security_middleware
    setup_security_middleware(app)

    # ─── Error Handlers ──────────────────────────────────────────────
    @app.errorhandler(403)
    def forbidden(_error):
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found(_error):
        return render_template("errors/404.html"), 404

    @app.errorhandler(429)
    def rate_limited(_error):
        return render_template("errors/403.html", message="Rate limit exceeded. Please try again later."), 429

    @app.errorhandler(500)
    def internal_error(_error):
        db.session.rollback()
        return render_template("errors/500.html"), 500

    # ─── Create Tables (development convenience) ─────────────────────
    with app.app_context():
        from . import models  # noqa: F401
        db.create_all()

    return app
