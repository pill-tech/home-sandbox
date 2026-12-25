/** What the client throws. Everything is a {@link HomeSandboxError}; no message ever holds the API token. */

/** Any failure of this SDK. */
export class HomeSandboxError extends Error {
  override name = "HomeSandboxError";
}

/** The daemon could not be reached, or the connection broke before a whole answer came. */
export class ConnectionError extends HomeSandboxError {
  override name = "ConnectionError";
}

/** No connection, no answer or no running sandbox in time. */
export class TimeoutError extends HomeSandboxError {
  override name = "TimeoutError";
}

/** The answer was not what the API promises: not HTTP, not JSON, a malformed stream. */
export class ProtocolError extends HomeSandboxError {
  override name = "ProtocolError";
}

/**
 * The daemon said no.
 *
 * `status` is the HTTP status, or 0 for an `error` event inside a stream that had begun with 200. `code` is the daemon's
 * error code (`http_<status>` when it sent none) and `extra` its further fields, such as `used_bytes` and `cap_bytes` of
 * `persistent_quota_exceeded`.
 */
export class ApiError extends HomeSandboxError {
  override name = "ApiError";
  readonly status: number;
  readonly code: string;
  readonly extra: Record<string, unknown>;

  constructor(status: number, code: string, message: string, extra: Record<string, unknown> = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }

  override toString(): string {
    const where = this.status ? `${this.status} ${this.code}` : this.code;
    return `${this.name}: ${where}${this.message ? `: ${this.message}` : ""}`;
  }
}

/** 400. */
export class BadRequestError extends ApiError {
  override name = "BadRequestError";
}

/** 401: a missing, wrong, expired or revoked token. */
export class UnauthorizedError extends ApiError {
  override name = "UnauthorizedError";
}

/** 403: the token may not do this, or the sandbox does not allow it. */
export class ForbiddenError extends ApiError {
  override name = "ForbiddenError";
}

/** 404. */
export class NotFoundError extends ApiError {
  override name = "NotFoundError";
}

/** 409: the resource is in the wrong state for the request. */
export class ConflictError extends ApiError {
  override name = "ConflictError";
}

/** 413. */
export class PayloadTooLargeError extends ApiError {
  override name = "PayloadTooLargeError";
}

/** 429: too many streams, processes, reads or writes at once. */
export class RateLimitError extends ApiError {
  override name = "RateLimitError";
}

/** 501: the sandbox's guest agent predates the feature. */
export class UnsupportedError extends ApiError {
  override name = "UnsupportedError";
}

/** 503: no room for it now, or the daemon is paused or shutting down. */
export class CapacityError extends ApiError {
  override name = "CapacityError";
}

const BY_STATUS: Record<number, typeof ApiError> = {
  400: BadRequestError,
  401: UnauthorizedError,
  403: ForbiddenError,
  404: NotFoundError,
  409: ConflictError,
  413: PayloadTooLargeError,
  429: RateLimitError,
  501: UnsupportedError,
  503: CapacityError,
};

/** The {@link ApiError} subclass for `status`. */
export function apiError(status: number, code: string, message: string, extra?: Record<string, unknown>): ApiError {
  return new (BY_STATUS[status] ?? ApiError)(status, code, message, extra);
}
