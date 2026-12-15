"""Shared pytest fixtures.

All tests use ONLY synthetic passwords. No real personal passwords are ever
used or requested.
"""

import os
import sys

import pytest

# Make the project importable when pytest is run from the project root.
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app  # noqa: E402


@pytest.fixture()
def app():
    application = create_app("testing")
    application.config.update(TESTING=True)
    return application


@pytest.fixture()
def client(app):
    return app.test_client()
