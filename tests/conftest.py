"""Pytest configuration and shared fixtures for py-osv-scanner."""

from __future__ import annotations

import pytest

from tests.oracle import find_osv_scanner


@pytest.fixture(scope="session")
def require_oracle() -> str:
    binary = find_osv_scanner()
    if binary is None:
        pytest.skip("Local osv-scanner binary not available")
    return binary
