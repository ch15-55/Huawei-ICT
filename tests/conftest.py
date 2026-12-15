"""Shared test isolation.

Tests must not depend on a developer's local ``.env``: blank model names or a
custom demo password would otherwise leak into ``load_settings()`` and make the
suite fail for reasons unrelated to the code under test.
"""

from __future__ import annotations

import os

import pytest

_TEST_ENV = {
    "MOCK_MODE": "true",
    "MAAS_BASE_URL": "",
    "MAAS_API_KEY": "",
    "MAAS_PLANNER_MODEL": "qwen3-32b",
    "MAAS_READER_MODEL": "qwen3-8b",
    "AUTH_USERNAME": "admin",
    "AUTH_PASSWORD": "skillwall-demo-pass",
    "JWT_SECRET": "skillwall-test-jwt-secret",
    "REDIS_URL": "",
    "DATABASE_URL": "sqlite:///:memory:",
    "CANARY_PREFIX": "SW-CANARY-",
}


@pytest.fixture(scope="session", autouse=True)
def isolated_environment() -> None:
    previous = {name: os.environ.get(name) for name in _TEST_ENV}
    os.environ.update(_TEST_ENV)
    try:
        yield
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value