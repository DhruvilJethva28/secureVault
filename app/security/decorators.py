"""
Security decorators for authorization.

Provides role-based and ownership-based access control.
These decorators enforce server-side authorization checks —
OWASP A01 (Broken Access Control) mitigation.
"""

from functools import wraps

from flask import abort, flash, redirect, url_for
from flask_login import current_user


def role_required(*roles):
    """
    Restrict access to users with specific roles.

    Usage:
        @role_required('admin')
        def admin_panel():
            ...

        @role_required('admin', 'moderator')
        def moderation_queue():
            ...
    """
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated:
                flash("Please log in to access this page.", "warning")
                return redirect(url_for("auth.login"))
            if current_user.role not in roles:
                from app.auth.utils import log_security_event
                log_security_event(
                    current_user.id,
                    "ACCESS_DENIED",
                    f"Role '{current_user.role}' denied for {roles}",
                )
                abort(403)
            return f(*args, **kwargs)
        return decorated_function
    return decorator


def owner_required(model_class, id_param="id"):
    """
    Ensure the current user owns the requested resource.

    Usage:
        @owner_required(Note, 'note_id')
        def edit_note(note_id):
            ...

    Args:
        model_class: The SQLAlchemy model to look up.
        id_param: The URL parameter name for the resource ID.
    """
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated:
                flash("Please log in to access this page.", "warning")
                return redirect(url_for("auth.login"))

            resource_id = kwargs.get(id_param)
            resource = model_class.query.get_or_404(resource_id)

            # Allow access if the user owns the resource OR is an admin
            if resource.user_id != current_user.id and current_user.role != "admin":
                from app.auth.utils import log_security_event
                log_security_event(
                    current_user.id,
                    "ACCESS_DENIED",
                    f"User {current_user.id} tried to access {model_class.__name__} #{resource_id}",
                )
                abort(403)

            # Inject the resource into kwargs for convenience
            kwargs["resource"] = resource
            return f(*args, **kwargs)
        return decorated_function
    return decorator
