"""
SQLAlchemy data models for the Secure Web Application.

Models:
    - User: Authentication with bcrypt hashing, roles, and account lockout
    - Note: User-owned notes with timestamps
    - AuditLog: Security event tracking
"""

from datetime import datetime, timezone

from flask_login import UserMixin

from .extensions import db, bcrypt


class User(UserMixin, db.Model):
    """
    User model with secure password storage and account lockout.

    Security features:
        - Passwords are NEVER stored in plaintext — only bcrypt hashes
        - Account lockout after repeated failed login attempts
        - Role-based access control ('user' or 'admin')
    """

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(128), nullable=True)  # Nullable for OAuth users
    role = db.Column(db.String(20), nullable=False, default="user")
    is_active = db.Column(db.Boolean, default=True)

    # OAuth fields
    oauth_provider = db.Column(db.String(50), nullable=True)
    oauth_id = db.Column(db.String(200), nullable=True)

    # Account lockout
    failed_login_attempts = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)

    # Timestamps
    created_at = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc)
    )
    last_login = db.Column(db.DateTime, nullable=True)

    # Relationships
    notes = db.relationship("Note", backref="author", lazy="dynamic", cascade="all, delete-orphan")

    def set_password(self, password):
        """Hash and store the password using bcrypt."""
        self.password_hash = bcrypt.generate_password_hash(password).decode("utf-8")

    def check_password(self, password):
        """Verify a password against the stored hash."""
        if not self.password_hash:
            return False
        return bcrypt.check_password_hash(self.password_hash, password)

    def is_locked(self):
        """Check if the account is currently locked out."""
        if self.locked_until and self.locked_until > datetime.now(timezone.utc):
            return True
        # Auto-unlock if lockout period has passed
        if self.locked_until:
            self.failed_login_attempts = 0
            self.locked_until = None
            db.session.commit()
        return False

    def record_failed_login(self, max_attempts=5, lockout_minutes=15):
        """Increment failed login counter; lock account if threshold exceeded."""
        from datetime import timedelta

        self.failed_login_attempts += 1
        if self.failed_login_attempts >= max_attempts:
            self.locked_until = datetime.now(timezone.utc) + timedelta(minutes=lockout_minutes)
        db.session.commit()

    def record_successful_login(self):
        """Reset failed login counter and update last login time."""
        self.failed_login_attempts = 0
        self.locked_until = None
        self.last_login = datetime.now(timezone.utc)
        db.session.commit()

    def __repr__(self):
        return f"<User {self.username}>"


class Note(db.Model):
    """
    User-owned note with access control.

    Only the owning user (or an admin) can read/modify/delete a note.
    """

    __tablename__ = "notes"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    content = db.Column(db.Text, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)

    created_at = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc)
    )
    updated_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    def __repr__(self):
        return f"<Note {self.title[:30]}>"


class AuditLog(db.Model):
    """
    Security audit trail.

    Records all security-relevant events: logins, failed attempts,
    permission denials, data modifications.
    """

    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    action = db.Column(db.String(100), nullable=False)
    ip_address = db.Column(db.String(45), nullable=True)  # IPv6-ready
    user_agent = db.Column(db.String(300), nullable=True)
    details = db.Column(db.Text, nullable=True)
    timestamp = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc), index=True
    )

    def __repr__(self):
        return f"<AuditLog {self.action} at {self.timestamp}>"
