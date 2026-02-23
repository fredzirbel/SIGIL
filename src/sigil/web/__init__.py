"""Web dashboard for SIGIL.

The ``app`` object is importable as ``sigil.web:app`` for use with
uvicorn or the ``sigil dashboard`` CLI command.
"""

from sigil.web.app import app

__all__ = ["app"]
