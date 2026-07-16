"""
Configuration classes for the Secure Web Application.

All secrets are loaded from environment variables — NEVER hardcoded.
Three profiles: Development, Testing, Production.
"""

import os
from datetime import timedelta

from dotenv import load_dotenv

load_dotenv()


class BaseConfig:
    """Base configuration with security defaults."""

    # --- Core Flask ---
    SECRET_KEY = os.environ.get("SECRET_KEY", os.urandom(64).hex())
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # --- Session Security ---
    SESSION_COOKIE_HTTPONLY = True      # Prevent JS access to session cookie
    SESSION_COOKIE_SAMESITE = "Lax"    # CSRF mitigation for cross-site requests
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_DURATION = timedelta(days=14)

    # --- JWT Configuration ---
    JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY", os.urandom(64).hex())
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(
        seconds=int(os.environ.get("JWT_ACCESS_TOKEN_EXPIRES", 900))  # 15 minutes
    )
    JWT_REFRESH_TOKEN_EXPIRES = timedelta(
        seconds=int(os.environ.get("JWT_REFRESH_TOKEN_EXPIRES", 2592000))  # 30 days
    )
    JWT_TOKEN_LOCATION = ["headers"]
    JWT_HEADER_NAME = "Authorization"
    JWT_HEADER_TYPE = "Bearer"

    # --- Rate Limiting ---
    RATELIMIT_DEFAULT = os.environ.get("RATELIMIT_DEFAULT", "200 per day;50 per hour")
    RATELIMIT_STORAGE_URI = "memory://"

    # --- GitHub OAuth ---
    GITHUB_CLIENT_ID = os.environ.get("GITHUB_CLIENT_ID", "")
    GITHUB_CLIENT_SECRET = os.environ.get("GITHUB_CLIENT_SECRET", "")

    # --- Security Settings ---
    MAX_FAILED_LOGIN_ATTEMPTS = 5
    ACCOUNT_LOCKOUT_MINUTES = 15
    PASSWORD_MIN_LENGTH = 8

    # --- Talisman (Security Headers) ---
    # Configured in extensions.py, not here


class DevelopmentConfig(BaseConfig):
    """Development configuration — verbose logging, no HTTPS enforcement."""

    DEBUG = True
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:///secure_app.db"
    )
    SESSION_COOKIE_SECURE = False  # Allow HTTP in development
    WTF_CSRF_SSL_STRICT = False


class TestingConfig(BaseConfig):
    """Testing configuration — in-memory DB, CSRF disabled for test client."""

    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    WTF_CSRF_ENABLED = False  # Disable CSRF for automated tests
    SESSION_COOKIE_SECURE = False
    RATELIMIT_ENABLED = False


class ProductionConfig(BaseConfig):
    """Production configuration — maximum security."""

    DEBUG = False
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL")
    SESSION_COOKIE_SECURE = True  # Require HTTPS
    SESSION_COOKIE_SAMESITE = "Strict"


# Config map for easy access
config_map = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}
