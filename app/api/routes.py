"""
REST API routes — JWT-protected endpoints.

These endpoints are CSRF-exempt (the API blueprint is exempted in __init__.py)
because they use JWT Bearer tokens for authentication instead.

All database queries use SQLAlchemy ORM — inherently parameterized
to prevent SQL injection.
"""

from flask import jsonify, request
from flask_jwt_extended import (
    jwt_required, get_jwt_identity, get_jwt,
    create_access_token,
)

from app.api import api_bp
from app.extensions import db, limiter
from app.models import User, Note
from app.auth.utils import generate_tokens, revoke_token, log_security_event


@api_bp.route("/token", methods=["POST"])
@limiter.limit("5 per minute")
def get_token():
    """
    Exchange credentials for JWT access and refresh tokens.

    Request body (JSON):
        {"email": "...", "password": "..."}

    Returns:
        {"access_token": "...", "refresh_token": "..."}
    """
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Request body must be JSON"}), 400

    email = data.get("email", "").lower().strip()
    password = data.get("password", "")

    if not email or not password:
        return jsonify({"error": "Email and password are required"}), 400

    # Parameterized ORM query — SQL injection safe
    user = User.query.filter_by(email=email).first()

    if not user or not user.check_password(password):
        log_security_event(
            user.id if user else None,
            "API_AUTH_FAILED",
            f"Email: {email}",
        )
        return jsonify({"error": "Invalid credentials"}), 401

    if user.is_locked():
        return jsonify({"error": "Account temporarily locked"}), 403

    user.record_successful_login()
    tokens = generate_tokens(user)
    log_security_event(user.id, "API_TOKEN_ISSUED")

    return jsonify(tokens), 200


@api_bp.route("/token/refresh", methods=["POST"])
@jwt_required(refresh=True)
def refresh_token():
    """
    Refresh an expired access token using a valid refresh token.

    Requires: Authorization: Bearer <refresh_token>
    Returns: {"access_token": "..."}
    """
    identity = get_jwt_identity()
    claims = get_jwt()
    new_access_token = create_access_token(
        identity=identity,
        additional_claims={"role": claims.get("role"), "username": claims.get("username")},
    )
    return jsonify({"access_token": new_access_token}), 200


@api_bp.route("/token/revoke", methods=["POST"])
@jwt_required()
def revoke():
    """Revoke the current JWT (logout for API clients)."""
    jti = get_jwt()["jti"]
    revoke_token(jti)
    log_security_event(int(get_jwt_identity()), "API_TOKEN_REVOKED")
    return jsonify({"message": "Token revoked"}), 200


# ─── Notes CRUD ───────────────────────────────────────────────────────────────

@api_bp.route("/notes", methods=["GET"])
@jwt_required()
def list_notes():
    """List all notes belonging to the authenticated user."""
    user_id = int(get_jwt_identity())
    notes = Note.query.filter_by(user_id=user_id).order_by(Note.updated_at.desc()).all()

    return jsonify([
        {
            "id": n.id,
            "title": n.title,
            "content": n.content,
            "created_at": n.created_at.isoformat(),
            "updated_at": n.updated_at.isoformat() if n.updated_at else None,
        }
        for n in notes
    ]), 200


@api_bp.route("/notes", methods=["POST"])
@jwt_required()
def create_note():
    """Create a new note for the authenticated user."""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Request body must be JSON"}), 400

    title = data.get("title", "").strip()
    content = data.get("content", "").strip()

    if not title or not content:
        return jsonify({"error": "Title and content are required"}), 400

    if len(title) > 200:
        return jsonify({"error": "Title must be under 200 characters"}), 400

    if len(content) > 10000:
        return jsonify({"error": "Content must be under 10,000 characters"}), 400

    user_id = int(get_jwt_identity())
    note = Note(title=title, content=content, user_id=user_id)
    db.session.add(note)
    db.session.commit()

    return jsonify({
        "id": note.id,
        "title": note.title,
        "content": note.content,
        "created_at": note.created_at.isoformat(),
    }), 201


@api_bp.route("/notes/<int:note_id>", methods=["GET"])
@jwt_required()
def get_note(note_id):
    """Get a specific note (ownership check)."""
    user_id = int(get_jwt_identity())
    note = Note.query.get_or_404(note_id)

    if note.user_id != user_id:
        log_security_event(user_id, "API_ACCESS_DENIED", f"Note #{note_id}")
        return jsonify({"error": "Access denied"}), 403

    return jsonify({
        "id": note.id,
        "title": note.title,
        "content": note.content,
        "created_at": note.created_at.isoformat(),
        "updated_at": note.updated_at.isoformat() if note.updated_at else None,
    }), 200


@api_bp.route("/notes/<int:note_id>", methods=["DELETE"])
@jwt_required()
def delete_note(note_id):
    """Delete a note (ownership check)."""
    user_id = int(get_jwt_identity())
    note = Note.query.get_or_404(note_id)

    if note.user_id != user_id:
        log_security_event(user_id, "API_ACCESS_DENIED", f"Delete Note #{note_id}")
        return jsonify({"error": "Access denied"}), 403

    db.session.delete(note)
    db.session.commit()
    log_security_event(user_id, "API_NOTE_DELETED", f"Note #{note_id}")

    return jsonify({"message": "Note deleted"}), 200
