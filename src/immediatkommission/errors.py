"""Structured exception hierarchy for Immediatkommission v3.0."""

from __future__ import annotations


class ImmediatError(Exception):
    """Base error with a deterministic CLI exit code."""

    default_exit_code: int = 1

    def __init__(self, message: str, exit_code: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.exit_code = self.default_exit_code if exit_code is None else exit_code


class ConfigError(ImmediatError):
    default_exit_code = 2


class ProtocolError(ImmediatError):
    default_exit_code = 3


class GuardError(ImmediatError):
    default_exit_code = 4


class CustodyError(ImmediatError):
    default_exit_code = 5


class SignatureError(ImmediatError):
    default_exit_code = 6


class GateError(ImmediatError):
    """Refusal at Vorlage, Pflichtlauf, Citation, Replay, or Kanzlist gate."""

    default_exit_code = 7


class GitError(ImmediatError):
    default_exit_code = 8


class CapReachedError(ImmediatError):
    """Verwaltungsgrenze run cap hit or Akte halted in IMPASSE (exit 42)."""

    default_exit_code = 42
