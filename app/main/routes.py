"""
Main application routes — dashboard and Notes CRUD.

Security measures:
    - All state-changing forms include CSRF tokens
    - Notes are scoped to the authenticated user (ownership check)
    - Input sanitized via WTForms validators
    - SQLAlchemy ORM prevents SQL injection
"""

from flask import render_template, redirect, url_for, flash, request, abort
from flask_login import login_required, current_user

from app.extensions import db
from app.models import Note
from app.main import main_bp
from app.main.forms import NoteForm
from app.auth.utils import log_security_event


@main_bp.route("/")
def index():
    """Landing page — redirect authenticated users to dashboard."""
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    return render_template("main/index.html")


@main_bp.route("/dashboard")
@login_required
def dashboard():
    """User dashboard showing their notes."""
    # ORM query — parameterized, SQL-injection safe
    notes = (
        Note.query
        .filter_by(user_id=current_user.id)
        .order_by(Note.updated_at.desc())
        .all()
    )
    return render_template("main/dashboard.html", notes=notes)


@main_bp.route("/notes/new", methods=["GET", "POST"])
@login_required
def create_note():
    """Create a new note (CSRF-protected form)."""
    form = NoteForm()

    if form.validate_on_submit():
        note = Note(
            title=form.title.data.strip(),
            content=form.content.data.strip(),
            user_id=current_user.id,
        )
        db.session.add(note)
        db.session.commit()

        log_security_event(current_user.id, "NOTE_CREATED", f"Note #{note.id}")
        flash("Note created successfully!", "success")
        return redirect(url_for("main.dashboard"))

    return render_template("main/note_form.html", form=form, title="New Note")


@main_bp.route("/notes/<int:note_id>")
@login_required
def view_note(note_id):
    """View a single note (ownership check)."""
    note = Note.query.get_or_404(note_id)

    # Server-side ownership check — OWASP A01
    if note.user_id != current_user.id and current_user.role != "admin":
        log_security_event(
            current_user.id, "ACCESS_DENIED",
            f"Tried to view Note #{note_id}",
        )
        abort(403)

    return render_template("main/note_detail.html", note=note)


@main_bp.route("/notes/<int:note_id>/edit", methods=["GET", "POST"])
@login_required
def edit_note(note_id):
    """Edit a note (ownership check + CSRF)."""
    note = Note.query.get_or_404(note_id)

    if note.user_id != current_user.id and current_user.role != "admin":
        log_security_event(
            current_user.id, "ACCESS_DENIED",
            f"Tried to edit Note #{note_id}",
        )
        abort(403)

    form = NoteForm(obj=note)

    if form.validate_on_submit():
        note.title = form.title.data.strip()
        note.content = form.content.data.strip()
        db.session.commit()

        log_security_event(current_user.id, "NOTE_UPDATED", f"Note #{note.id}")
        flash("Note updated successfully!", "success")
        return redirect(url_for("main.view_note", note_id=note.id))

    return render_template("main/note_form.html", form=form, title="Edit Note", note=note)


@main_bp.route("/notes/<int:note_id>/delete", methods=["POST"])
@login_required
def delete_note(note_id):
    """Delete a note (ownership check + CSRF + POST only)."""
    note = Note.query.get_or_404(note_id)

    if note.user_id != current_user.id and current_user.role != "admin":
        log_security_event(
            current_user.id, "ACCESS_DENIED",
            f"Tried to delete Note #{note_id}",
        )
        abort(403)

    db.session.delete(note)
    db.session.commit()

    log_security_event(current_user.id, "NOTE_DELETED", f"Note #{note_id}")
    flash("Note deleted.", "info")
    return redirect(url_for("main.dashboard"))
