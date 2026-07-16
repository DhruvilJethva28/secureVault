"""
Security audit logging.

Provides structured logging for security events. In production,
this would integrate with SIEM systems (Splunk, ELK, etc.).
"""

import logging
from datetime import datetime, timezone

# Configure a dedicated security logger
security_logger = logging.getLogger("security_audit")
security_logger.setLevel(logging.INFO)

# Console handler with structured format
handler = logging.StreamHandler()
handler.setFormatter(
    logging.Formatter(
        "[%(asctime)s] SECURITY %(levelname)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
)
security_logger.addHandler(handler)


def log_audit(action, user_id=None, ip_address=None, details=None):
    """
    Log a security event to both the database and the security logger.

    Args:
        action: Event type (e.g., 'LOGIN_SUCCESS', 'ACCESS_DENIED').
        user_id: The user involved (None for anonymous).
        ip_address: Client IP address.
        details: Additional context.
    """
    timestamp = datetime.now(timezone.utc).isoformat()
    message = (
        f"action={action} user_id={user_id} ip={ip_address} "
        f"time={timestamp} details={details}"
    )
    security_logger.info(message)
