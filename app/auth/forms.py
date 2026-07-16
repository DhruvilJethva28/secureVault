"""
Authentication forms with CSRF protection and server-side validation.

Every form uses Flask-WTF which automatically includes CSRF tokens.
Custom validators enforce password strength requirements.
"""

import re

from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, BooleanField, SubmitField
from wtforms.validators import (
    DataRequired,
    Email,
    Length,
    EqualTo,
    ValidationError,
)

from app.models import User


class RegistrationForm(FlaskForm):
    """User registration form with strong password validation."""

    username = StringField(
        "Username",
        validators=[
            DataRequired(message="Username is required."),
            Length(min=3, max=80, message="Username must be 3–80 characters."),
        ],
        render_kw={"placeholder": "Choose a username", "autocomplete": "username"},
    )
    email = StringField(
        "Email",
        validators=[
            DataRequired(message="Email is required."),
            Email(message="Please enter a valid email address."),
        ],
        render_kw={"placeholder": "you@example.com", "autocomplete": "email"},
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required."),
            Length(min=8, message="Password must be at least 8 characters."),
        ],
        render_kw={"placeholder": "Create a strong password", "autocomplete": "new-password"},
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(message="Please confirm your password."),
            EqualTo("password", message="Passwords do not match."),
        ],
        render_kw={"placeholder": "Confirm your password", "autocomplete": "new-password"},
    )
    submit = SubmitField("Create Account")

    def validate_username(self, field):
        """Ensure username is unique and contains only safe characters."""
        if not re.match(r"^[a-zA-Z0-9_]+$", field.data):
            raise ValidationError("Username can only contain letters, numbers, and underscores.")
        if User.query.filter_by(username=field.data).first():
            raise ValidationError("This username is already taken.")

    def validate_email(self, field):
        """Ensure email is unique."""
        if User.query.filter_by(email=field.data.lower()).first():
            raise ValidationError("An account with this email already exists.")

    def validate_password(self, field):
        """Enforce password complexity requirements (OWASP recommendation)."""
        password = field.data
        errors = []
        if not re.search(r"[A-Z]", password):
            errors.append("one uppercase letter")
        if not re.search(r"[a-z]", password):
            errors.append("one lowercase letter")
        if not re.search(r"\d", password):
            errors.append("one digit")
        if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
            errors.append("one special character (!@#$%^&*...)")
        if errors:
            raise ValidationError(f"Password must contain at least: {', '.join(errors)}.")


class LoginForm(FlaskForm):
    """Login form with CSRF protection."""

    email = StringField(
        "Email",
        validators=[
            DataRequired(message="Email is required."),
            Email(message="Please enter a valid email address."),
        ],
        render_kw={"placeholder": "you@example.com", "autocomplete": "email"},
    )
    password = PasswordField(
        "Password",
        validators=[DataRequired(message="Password is required.")],
        render_kw={"placeholder": "Enter your password", "autocomplete": "current-password"},
    )
    remember = BooleanField("Remember me")
    submit = SubmitField("Sign In")
