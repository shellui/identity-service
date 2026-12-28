"""Strict parsing of setup-related claims (JWT booleans and scalars)."""

from __future__ import annotations

def strict_bool_claim(raw: object) -> bool:
    """True only for JSON boolean ``true`` (no string or numeric truthiness)."""
    return raw is True
