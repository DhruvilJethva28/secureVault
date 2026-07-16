"""
Authentication utility functions.

Handles JWT token creation, password hashing wrappers,
and token blocklist management.
"""

from flask import request
from flask_jwt_extended import create_access_token, create_refresh_token

from app.extensions import jwt_blocklist
from app.models import AuditLog, db


def generate_tokens(user):
    """
    Generate JWT access and refresh tokens for a user.

    Returns:
        dict with 'access_token' and 'refresh_token'.
    """
    identity = str(user.id)
    additional_claims = {"role": user.role, "username": user.username}

    access_token = create_access_token(
        identity=identity, additional_claims=additional_claims
    )
    refresh_token = create_refresh_token(
        identity=identity, additional_claims=additional_claims
    )

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
    }


def revoke_token(jti):
    """Add a JWT ID to the blocklist (invalidates the token)."""
    jwt_blocklist.add(jti)


def log_security_event(user_id, action, details=None):
    """
    Record a security-relevant event to the audit log.

    Args:
        user_id: The user involved (or None for anonymous events).
        action: Short action name (e.g., 'LOGIN_SUCCESS', 'LOGIN_FAILED').
        details: Optional additional context.
    """
    log_entry = AuditLog(
        user_id=user_id,
        action=action,
        ip_address=request.remote_addr if request else None,
        user_agent=str(request.user_agent)[:300] if request else None,
        details=details,
    )
    db.session.add(log_entry)
    db.session.commit()
