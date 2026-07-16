"""
Pytest fixtures for the Secure Web Application tests.

Provides:
    - Test application with TestingConfig
    - Test database with automatic setup/teardown
    - Authenticated client helper
"""

import pytest

from app import create_app
from app.extensions import db as _db
from app.models import User


@pytest.fixture(scope="session")
def app():
    """Create a test Flask application."""
    app = create_app("testing")
    yield app


@pytest.fixture(scope="function")
def db(app):
    """Provide a fresh database for each test function."""
    with app.app_context():
        _db.create_all()
        yield _db
        _db.session.rollback()
        _db.drop_all()


@pytest.fixture
def client(app, db):
    """Provide a test client with a fresh database."""
    with app.test_client() as client:
        with app.app_context():
            yield client


@pytest.fixture
def sample_user(db):
    """Create a sample user for testing."""
    user = User(
        username="testuser",
        email="test@example.com",
        role="user",
    )
    user.set_password("SecurePass123!")
    db.session.add(user)
    db.session.commit()
    return user


@pytest.fixture
def admin_user(db):
    """Create an admin user for testing."""
    user = User(
        username="adminuser",
        email="admin@example.com",
        role="admin",
    )
    user.set_password("AdminPass456!")
    db.session.add(user)
    db.session.commit()
    return user


@pytest.fixture
def auth_client(client, sample_user):
    """Provide an authenticated test client."""
    client.post("/auth/login", data={
        "email": "test@example.com",
        "password": "SecurePass123!",
    }, follow_redirects=True)
    return client
