"""Standalone tests use the same platforms marker spelling as Hermes."""
import sys

import pytest


def pytest_configure(config):
    config.addinivalue_line("markers", "platforms(spec): supported host platform")


def pytest_collection_modifyitems(items):
    for item in items:
        marker = item.get_closest_marker("platforms")
        if marker and marker.args != ("linux",):
            raise pytest.UsageError("This Linux-first suite supports only platforms('linux')")
        if marker and sys.platform != "linux":
            item.add_marker(pytest.mark.skip(reason="Linux BrowserServer transport"))
