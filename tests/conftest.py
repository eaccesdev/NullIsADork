"""Shared fixtures and path setup for all tests."""

import sys
import os
import tempfile

import pytest

# Ensure project root is importable
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture(scope="session")
def dorker_config():
    """Session-scoped DorkerConfig with defaults."""
    from config_v3 import DorkerConfig
    return DorkerConfig()


@pytest.fixture
def tmp_db_path(tmp_path):
    """Provide a fresh temp DB path per test."""
    return str(tmp_path / "test_dorker.db")


@pytest.fixture
def dorker_db(tmp_db_path):
    """Fresh DorkerDB instance using a temp file."""
    from persistence import DorkerDB
    return DorkerDB(tmp_db_path)


@pytest.fixture(scope="session")
def sqli_scanner():
    """Session-scoped SQLiScanner."""
    from sqli_scanner import SQLiScanner
    return SQLiScanner()
