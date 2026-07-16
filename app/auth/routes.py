"""
Authentication routes — register, login, logout, OAuth, and profile.

Security measures implemented:
    - CSRF protection on all forms (via Flask-WTF)
    - Bcrypt password hashing (never plaintext)
    - Account lockout after repeated failures
    - Rate limiting on login endpoint
    - Audit logging for all auth events
    - Input validation and sanitization
"""

from flask import (
    render_template, redirect, url_for, flash, request, current_app,
)
from flask_login import login_user, logout_user, login_required, current_user

from app.extensions import db, limiter
from app.models import User
from app.auth import auth_bp
from app.auth.forms import RegistrationForm, LoginForm
from app.auth.utils import log_security_event


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def register():
    """
    User registration with input validation and password hashing.

    OWASP mitigations:
        - A02 (Cryptographic Failures): Bcrypt hashing
        - A03 (Injection): Parameterized ORM queries
        - A07 (Auth Failures): Password complexity requirements
        - A08 (Data Integrity): CSRF token validation
    """
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))

    form = RegistrationForm()

    if form.validate_on_submit():
        user = User(
            username=form.username.data.strip(),
            email=form.email.data.lower().strip(),
            role="user",
        )
        user.set_password(form.password.data)

        db.session.add(user)
        db.session.commit()

        log_security_event(user.id, "REGISTER_SUCCESS")
        flash("Account created successfully! Please log in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():
    """
    User login with brute-force protection.

    OWASP mitigations:
        - A04 (Insecure Design): Account lockout, rate limiting
        - A07 (Auth Failures): Constant-time password comparison (bcrypt)
        - A09 (Logging): Failed login attempts logged
    """
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))

    form = LoginForm()

    if form.validate_on_submit():
        # Use parameterized ORM query — prevents SQL injection
        user = User.query.filter_by(email=form.email.data.lower().strip()).first()

        if user is None:
            # Generic error — don't reveal if the email exists
            log_security_event(None, "LOGIN_FAILED", f"Unknown email attempt: {form.email.data}")
            flash("Invalid email or password.", "danger")
            return render_template("auth/login.html", form=form)

        # Check account lockout
        if user.is_locked():
            log_security_event(user.id, "LOGIN_BLOCKED", "Account locked")
            flash("Account is temporarily locked due to too many failed attempts. Please try again later.", "danger")
            return render_template("auth/login.html", form=form)

        # Verify password (bcrypt — constant time comparison)
        if not user.check_password(form.password.data):
            user.record_failed_login(
                max_attempts=current_app.config.get("MAX_FAILED_LOGIN_ATTEMPTS", 5),
                lockout_minutes=current_app.config.get("ACCOUNT_LOCKOUT_MINUTES", 15),
            )
            log_security_event(user.id, "LOGIN_FAILED", f"Attempt #{user.failed_login_attempts}")
            flash("Invalid email or password.", "danger")
            return render_template("auth/login.html", form=form)

        # Successful login
        user.record_successful_login()
        login_user(user, remember=form.remember.data)
        log_security_event(user.id, "LOGIN_SUCCESS")

        # Redirect to the originally requested page (safe redirect)
        next_page = request.args.get("next")
        if next_page and not _is_safe_redirect(next_page):
            next_page = None

        flash(f"Welcome back, {user.username}!", "success")
        return redirect(next_page or url_for("main.dashboard"))

    return render_template("auth/login.html", form=form)


@auth_bp.route("/logout")
@login_required
def logout():
    """Log out the user and invalidate the session."""
    log_security_event(current_user.id, "LOGOUT")
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/profile")
@login_required
def profile():
    """View user profile (authenticated users only)."""
    return render_template("auth/profile.html", user=current_user)


# ─── GitHub OAuth ─────────────────────────────────────────────────────────────

@auth_bp.route("/github")
def github_login():
    """Redirect to GitHub for OAuth authorization."""
    oauth = current_app.extensions.get("oauth")
    if not oauth:
        flash("GitHub OAuth is not configured.", "warning")
        return redirect(url_for("auth.login"))
    return oauth.github.authorize_redirect(url_for("auth.github_callback", _external=True))


@auth_bp.route("/github/callback")
def github_callback():
    """
    Handle GitHub OAuth callback.

    Creates a new user or links to an existing account.
    """
    oauth = current_app.extensions.get("oauth")
    if not oauth:
        flash("GitHub OAuth is not configured.", "warning")
        return redirect(url_for("auth.login"))

    try:
        token = oauth.github.authorize_access_token()
        resp = oauth.github.get("user", token=token)
        github_user = resp.json()
    except Exception:
        log_security_event(None, "OAUTH_FAILED", "GitHub OAuth error")
        flash("GitHub authentication failed. Please try again.", "danger")
        return redirect(url_for("auth.login"))

    github_id = str(github_user.get("id"))
    email = github_user.get("email") or f"{github_user['login']}@github.oauth"
    username = github_user.get("login", "github_user")

    # Find existing user by OAuth ID or email
    user = User.query.filter_by(oauth_provider="github", oauth_id=github_id).first()
    if not user:
        user = User.query.filter_by(email=email).first()

    if not user:
        # Create new user from OAuth
        user = User(
            username=username,
            email=email,
            oauth_provider="github",
            oauth_id=github_id,
            role="user",
        )
        db.session.add(user)
        db.session.commit()
        log_security_event(user.id, "OAUTH_REGISTER", "GitHub")
    else:
        # Link OAuth if not already linked
        if not user.oauth_provider:
            user.oauth_provider = "github"
            user.oauth_id = github_id
            db.session.commit()

    user.record_successful_login()
    login_user(user)
    log_security_event(user.id, "OAUTH_LOGIN", "GitHub")
    flash(f"Welcome, {user.username}!", "success")
    return redirect(url_for("main.dashboard"))


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _is_safe_redirect(target):
    """
    Prevent open redirect attacks.

    Only allow redirects to URLs on the same host.
    """
    from urllib.parse import urlparse, urljoin

    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return test_url.scheme in ("http", "https") and ref_url.netloc == test_url.netloc
