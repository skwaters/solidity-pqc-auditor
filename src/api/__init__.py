"""Thin HTTP API wrapping the shared audit pipeline."""

from api.app import create_app

__all__ = ["create_app"]
