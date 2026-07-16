"""
Authentication tests — registration, login, logout, and JWT.

Tests cover:
    - Valid/invalid registration
    - Password hashing verification
    - Login with valid/invalid credentials
    - Account lockout after failed attempts
    - JWT token generation and validation
    - Logout and session invalidation
"""

import json


class TestRegistration:
    """Tests for user registration."""

    def test_register_valid_user(self, client, db):
        """Registration with valid data should succeed."""
        response = client.post("/auth/register", data={
            "username": "newuser",
            "email": "new@example.com",
            "password": "StrongPass1!",
            "confirm_password": "StrongPass1!",
        }, follow_redirects=True)
        assert response.status_code == 200
        assert b"Account created successfully" in response.data

    def test_register_weak_password(self, client, db):
        """Registration with a weak password should be rejected."""
        response = client.post("/auth/register", data={
            "username": "weakuser",
            "email": "weak@example.com",
            "password": "weak",
            "confirm_password": "weak",
        }, follow_redirects=True)
        assert response.status_code == 200
        assert b"Password must" in response.data or b"at least 8" in response.data

    def test_register_password_no_uppercase(self, client, db):
        """Password without uppercase should fail validation."""
        response = client.post("/auth/register", data={
            "username": "testuser2",
            "email": "test2@example.com",
            "password": "nouppercase1!",
            "confirm_password": "nouppercase1!",
        }, follow_redirects=True)
        assert b"uppercase" in response.data

    def test_register_duplicate_email(self, client, sample_user):
        """Registration with an existing email should be rejected."""
        response = client.post("/auth/register", data={
            "username": "anotheruser",
            "email": "test@example.com",  # Already exists
            "password": "StrongPass1!",
            "confirm_password": "StrongPass1!",
        }, follow_redirects=True)
        assert b"already exists" in response.data

    def test_register_password_mismatch(self, client, db):
        """Mismatched passwords should be rejected."""
        response = client.post("/auth/register", data={
            "username": "mismatch",
            "email": "mismatch@example.com",
            "password": "StrongPass1!",
            "confirm_password": "DifferentPass1!",
        }, follow_redirects=True)
        assert b"do not match" in response.data


class TestLogin:
    """Tests for user login."""

    def test_login_valid_credentials(self, client, sample_user):
        """Login with correct credentials should succeed."""
        response = client.post("/auth/login", data={
            "email": "test@example.com",
            "password": "SecurePass123!",
        }, follow_redirects=True)
        assert response.status_code == 200
        assert b"Welcome back" in response.data

    def test_login_invalid_password(self, client, sample_user):
        """Login with wrong password should fail gracefully."""
        response = client.post("/auth/login", data={
            "email": "test@example.com",
            "password": "WrongPassword123!",
        }, follow_redirects=True)
        assert b"Invalid email or password" in response.data

    def test_login_nonexistent_email(self, client, db):
        """Login with non-existent email should show generic error."""
        response = client.post("/auth/login", data={
            "email": "nonexistent@example.com",
            "password": "SomePass123!",
        }, follow_redirects=True)
        # Should NOT reveal that the email doesn't exist
        assert b"Invalid email or password" in response.data

    def test_password_is_hashed(self, sample_user):
        """Verify password is stored as a hash, not plaintext."""
        assert sample_user.password_hash is not None
        assert sample_user.password_hash != "SecurePass123!"
        assert sample_user.check_password("SecurePass123!")
        assert not sample_user.check_password("WrongPassword!")


class TestAccountLockout:
    """Tests for brute-force protection."""

    def test_account_lockout_after_failed_attempts(self, client, sample_user, app):
        """Account should lock after exceeding max failed login attempts."""
        max_attempts = app.config.get("MAX_FAILED_LOGIN_ATTEMPTS", 5)

        for i in range(max_attempts):
            client.post("/auth/login", data={
                "email": "test@example.com",
                "password": "WrongPassword!",
            })

        # Next attempt should show lockout message
        response = client.post("/auth/login", data={
            "email": "test@example.com",
            "password": "SecurePass123!",  # Even correct password
        }, follow_redirects=True)
        assert b"locked" in response.data.lower()


class TestLogout:
    """Tests for logout."""

    def test_logout(self, auth_client):
        """Logout should invalidate the session."""
        response = auth_client.get("/auth/logout", follow_redirects=True)
        assert response.status_code == 200
        assert b"logged out" in response.data.lower()

    def test_access_dashboard_after_logout(self, auth_client):
        """Accessing a protected page after logout should redirect to login."""
        auth_client.get("/auth/logout")
        response = auth_client.get("/dashboard", follow_redirects=True)
        assert b"Sign In" in response.data or b"log in" in response.data.lower()


class TestJWTAPI:
    """Tests for JWT token API."""

    def test_get_token_valid(self, client, sample_user):
        """Getting a token with valid credentials should succeed."""
        response = client.post("/api/token",
            data=json.dumps({"email": "test@example.com", "password": "SecurePass123!"}),
            content_type="application/json",
        )
        assert response.status_code == 200
        data = response.get_json()
        assert "access_token" in data
        assert "refresh_token" in data

    def test_get_token_invalid(self, client, sample_user):
        """Getting a token with invalid credentials should fail."""
        response = client.post("/api/token",
            data=json.dumps({"email": "test@example.com", "password": "WrongPass!"}),
            content_type="application/json",
        )
        assert response.status_code == 401

    def test_api_access_without_token(self, client, db):
        """Accessing API without a token should return 401."""
        response = client.get("/api/notes")
        assert response.status_code == 401

    def test_api_access_with_token(self, client, sample_user):
        """Accessing API with a valid token should succeed."""
        # Get token
        token_response = client.post("/api/token",
            data=json.dumps({"email": "test@example.com", "password": "SecurePass123!"}),
            content_type="application/json",
        )
        access_token = token_response.get_json()["access_token"]

        # Use token
        response = client.get("/api/notes",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert response.status_code == 200
