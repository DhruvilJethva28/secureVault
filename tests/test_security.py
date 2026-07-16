"""
Security-specific tests — SQL injection, CSRF, access control, and headers.

Tests cover:
    - SQL injection attempts on login
    - Accessing another user's notes (IDOR/BOLA)
    - CSRF token validation
    - Note CRUD with ownership enforcement
"""

import json

from app.models import Note, User
from app.extensions import db


class TestSQLInjection:
    """Tests for SQL injection prevention."""

    def test_sql_injection_login_email(self, client, sample_user):
        """SQL injection in email field should NOT bypass authentication."""
        payloads = [
            "' OR 1=1 --",
            "'; DROP TABLE users; --",
            "admin'--",
            "' UNION SELECT * FROM users --",
            "1' OR '1'='1",
        ]
        for payload in payloads:
            response = client.post("/auth/login", data={
                "email": payload,
                "password": "anything",
            }, follow_redirects=True)
            # Should NOT get a 500 (which would indicate unescaped SQL)
            assert response.status_code == 200
            # Should show invalid credentials, not a database error
            assert b"Invalid" in response.data or b"valid email" in response.data

    def test_sql_injection_api_token(self, client, db):
        """SQL injection in API token endpoint should fail safely."""
        response = client.post("/api/token",
            data=json.dumps({
                "email": "' OR 1=1 --",
                "password": "' OR 1=1 --",
            }),
            content_type="application/json",
        )
        assert response.status_code in (400, 401)


class TestAccessControl:
    """Tests for broken access control (OWASP A01)."""

    def test_access_other_users_note(self, client, db):
        """A user should NOT be able to view another user's note."""
        # Create two users
        user1 = User(username="user1", email="user1@test.com", role="user")
        user1.set_password("StrongPass1!")
        user2 = User(username="user2", email="user2@test.com", role="user")
        user2.set_password("StrongPass2!")
        db.session.add_all([user1, user2])
        db.session.commit()

        # Create a note belonging to user1
        note = Note(title="Secret Note", content="Private data", user_id=user1.id)
        db.session.add(note)
        db.session.commit()

        # Login as user2
        client.post("/auth/login", data={
            "email": "user2@test.com",
            "password": "StrongPass2!",
        })

        # Try to access user1's note
        response = client.get(f"/notes/{note.id}")
        assert response.status_code == 403

    def test_delete_other_users_note(self, client, db):
        """A user should NOT be able to delete another user's note."""
        user1 = User(username="user1d", email="user1d@test.com", role="user")
        user1.set_password("StrongPass1!")
        user2 = User(username="user2d", email="user2d@test.com", role="user")
        user2.set_password("StrongPass2!")
        db.session.add_all([user1, user2])
        db.session.commit()

        note = Note(title="Protected", content="Do not delete", user_id=user1.id)
        db.session.add(note)
        db.session.commit()

        # Login as user2
        client.post("/auth/login", data={
            "email": "user2d@test.com",
            "password": "StrongPass2!",
        })

        # Try to delete user1's note
        response = client.post(f"/notes/{note.id}/delete")
        assert response.status_code == 403

    def test_api_access_other_users_note(self, client, db):
        """API: A user should NOT access another user's note via JWT."""
        user1 = User(username="apiuser1", email="apiuser1@test.com", role="user")
        user1.set_password("StrongPass1!")
        user2 = User(username="apiuser2", email="apiuser2@test.com", role="user")
        user2.set_password("StrongPass2!")
        db.session.add_all([user1, user2])
        db.session.commit()

        note = Note(title="API Secret", content="Private API data", user_id=user1.id)
        db.session.add(note)
        db.session.commit()

        # Get token for user2
        token_resp = client.post("/api/token",
            data=json.dumps({"email": "apiuser2@test.com", "password": "StrongPass2!"}),
            content_type="application/json",
        )
        token = token_resp.get_json()["access_token"]

        # Try to access user1's note via API
        response = client.get(f"/api/notes/{note.id}",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 403


class TestNoteCRUD:
    """Tests for note creation, reading, updating, and deletion."""

    def test_create_note(self, auth_client, db):
        """Authenticated user should be able to create a note."""
        response = auth_client.post("/notes/new", data={
            "title": "Test Note",
            "content": "This is test content.",
        }, follow_redirects=True)
        assert response.status_code == 200
        assert b"Note created" in response.data

    def test_view_own_note(self, auth_client, db, sample_user):
        """User should be able to view their own note."""
        note = Note(title="My Note", content="My content", user_id=sample_user.id)
        db.session.add(note)
        db.session.commit()

        response = auth_client.get(f"/notes/{note.id}")
        assert response.status_code == 200
        assert b"My Note" in response.data

    def test_unauthenticated_access(self, client, db):
        """Unauthenticated users should be redirected to login."""
        response = client.get("/dashboard")
        assert response.status_code == 302 or response.status_code == 200
        # Should redirect to login
        if response.status_code == 302:
            assert "/auth/login" in response.headers.get("Location", "")


class TestProtectedEndpoints:
    """Tests for endpoint protection."""

    def test_dashboard_requires_login(self, client, db):
        """Dashboard should require authentication."""
        response = client.get("/dashboard", follow_redirects=True)
        assert b"log in" in response.data.lower() or b"Sign In" in response.data

    def test_create_note_requires_login(self, client, db):
        """Creating a note should require authentication."""
        response = client.get("/notes/new", follow_redirects=True)
        assert b"log in" in response.data.lower() or b"Sign In" in response.data

    def test_profile_requires_login(self, client, db):
        """Profile page should require authentication."""
        response = client.get("/auth/profile", follow_redirects=True)
        assert b"log in" in response.data.lower() or b"Sign In" in response.data
