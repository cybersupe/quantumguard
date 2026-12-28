"""Compatibility entry point. The application lives in api.py.

This file used to hold a second, outdated API with a default JWT secret. It could not
start (it imported a package that was never in requirements.txt).
"""

from api import app  # noqa: F401
