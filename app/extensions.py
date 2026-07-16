"""
Centralized Flask extension initialization.

All extensions are created here without binding to an app instance.
They are initialized with the app inside the app factory (__init__.py).
"""

from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_login import LoginManager
from flask_bcrypt import Bcrypt
from flask_jwt_extended import JWTManager
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# --- Database ---
db = SQLAlchemy()
migrate = Migrate()

# --- Authentication ---
bcrypt = Bcrypt()
login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message = "Please log in to access this page."
login_manager.login_message_category = "warning"
login_manager.session_protection = "strong"  # Regenerate session on IP/UA change

# --- JWT ---
jwt = JWTManager()

# --- In-memory JWT blocklist (use Redis in production) ---
jwt_blocklist = set()

# --- CSRF Protection ---
csrf = CSRFProtect()

# --- Rate Limiting ---
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://",
)
