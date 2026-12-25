"""WSGI entry point for running the portal under a production WSGI server behind TLS.

Example::

    CLINQUIRY_DATABASE=/data/clinquiry.sqlite3 CLINQUIRY_PORTAL_SECRET_KEY_FILE=/run/secrets/portal \\
        <wsgi-server> clinquiry.wsgi:app
"""
from __future__ import annotations

import os

from .cli import _portal_secret
from .portal import create_app

app = create_app(os.environ.get("CLINQUIRY_DATABASE", "clinquiry.sqlite3"), _portal_secret(), cookie_secure=True)
