"""What the clients raise. Everything is a :class:`HomeSandboxError`; no message ever holds the API token."""
from __future__ import annotations

from typing import Any


class HomeSandboxError(Exception):
    """Any failure of this SDK."""


class ConnectionError(HomeSandboxError):  # noqa: A001 - named as the other SDKs name it
    """The daemon could not be reached, or the connection broke before a whole answer came."""


class TimeoutError(HomeSandboxError):  # noqa: A001
    """No connection, no answer or no running sandbox in time."""


class ProtocolError(HomeSandboxError):
    """The answer was not what the API promises: not HTTP, not JSON, a malformed stream."""


class ApiError(HomeSandboxError):
    """The daemon said no.

    ``status`` is the HTTP status, or 0 for an ``error`` event inside a stream that had begun with 200. ``code`` is
    the daemon's error code (``http_<status>`` when it sent none) and ``extra`` its further fields, such as
    ``used_bytes`` and ``cap_bytes`` of ``persistent_quota_exceeded``.
    """

    def __init__(self, status: int, code: str, message: str, extra: dict[str, Any] | None = None) -> None:
        super().__init__(status, code, message, extra)
        self.status = status
        self.code = code
        self.message = message
        self.extra: dict[str, Any] = dict(extra or {})

    def __str__(self) -> str:
        where = f"{self.status} {self.code}" if self.status else self.code
        return f"{where}: {self.message}" if self.message else where


class BadRequestError(ApiError):
    """400."""


class UnauthorizedError(ApiError):
    """401: a missing, wrong, expired or revoked token."""


class ForbiddenError(ApiError):
    """403: the token may not do this, or the sandbox does not allow it."""


class NotFoundError(ApiError):
    """404."""


class ConflictError(ApiError):
    """409: the resource is in the wrong state for the request."""


class PayloadTooLargeError(ApiError):
    """413."""


class RateLimitError(ApiError):
    """429: too many streams, processes, reads or writes at once."""


class UnsupportedError(ApiError):
    """501: the sandbox's guest agent predates the feature."""


class CapacityError(ApiError):
    """503: no room for it now, or the daemon is paused or shutting down."""


BY_STATUS: dict[int, type[ApiError]] = {
    400: BadRequestError,
    401: UnauthorizedError,
    403: ForbiddenError,
    404: NotFoundError,
    409: ConflictError,
    413: PayloadTooLargeError,
    429: RateLimitError,
    501: UnsupportedError,
    503: CapacityError,
}


def api_error(status: int, code: str, message: str, extra: dict[str, Any] | None = None) -> ApiError:
    """The :class:`ApiError` subclass for ``status``."""
    return BY_STATUS.get(status, ApiError)(status, code, message, extra)
