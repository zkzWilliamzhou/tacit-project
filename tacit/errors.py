"""Typed errors. Every error carries a stable category and a public exit code."""

from __future__ import annotations


class TacitError(Exception):
    """Base class. Subclasses map to the CLI exit-code contract."""

    category = "internal"
    exit_code = 3

    def __init__(self, message: str, *, detail: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail

    def as_dict(self) -> dict:
        return {
            "category": self.category,
            "message": self.message,
            "detail": self.detail,
            "exit_code": self.exit_code,
        }


class UsageError(TacitError):
    category = "usage"
    exit_code = 2


class InputError(TacitError):
    category = "input"
    exit_code = 2


class ContainmentError(InputError):
    category = "path_rejected"


class ResourceError(InputError):
    category = "resource_exceeded"


class ParseError(InputError):
    category = "parse_error"


class SchemaError(InputError):
    category = "schema_error"


class ProbeError(InputError):
    category = "probe_error"


class StateCorruptError(TacitError):
    category = "state_corrupt"
    exit_code = 3


class InternalError(TacitError):
    category = "internal"
    exit_code = 3
