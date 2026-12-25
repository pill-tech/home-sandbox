"""What both clients share: where the daemon is, what a request and an answer look like, and the blocking transport."""
from __future__ import annotations

import http.client
import json
import os
import re
import ssl
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Generic, Iterator, Mapping, TypeVar
from urllib.parse import quote, urlencode, urlsplit

from . import errors

VERSION = "1.1.0"
DEFAULT_URL = "http://127.0.0.1:7420"
# The largest line of a stream, and the largest answer of an error status that is read.
MAX_LINE = 16 * 1024 * 1024
MAX_ERROR_BODY = 64 * 1024
CHUNK = 64 * 1024

E = TypeVar("E")


class Unset:
    """The type of :data:`UNSET`: an argument that was not given, where None means something."""

    def __repr__(self) -> str:
        return "UNSET"


UNSET = Unset()


class _Token:
    """Keeps the token out of every repr, log line and traceback that shows objects."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def __repr__(self) -> str:
        return "<redacted>"

    def reveal(self) -> str:
        return self._value


def _find_token(token: str | None, token_file: str | os.PathLike[str] | None) -> str:
    if token is None:
        token = os.environ.get("HSBX_TOKEN") or None
    if token is None:
        path = token_file if token_file is not None else os.environ.get("HSBX_TOKEN_FILE") or None
        if path is None:
            raise ValueError("no API token: pass token or token_file, or set HSBX_TOKEN or HSBX_TOKEN_FILE")
        with open(path, encoding="utf-8") as f:
            token = f.read().rstrip("\r\n")
    if not token:
        raise ValueError("the API token is empty")
    # Anything else could end the header it is sent in. The value is never part of the message.
    if not all("!" <= c <= "~" for c in token):
        raise ValueError("the API token must be printable ASCII without spaces or line breaks")
    return token


class Config:
    """Where the daemon is, the token for it and how long to wait."""

    def __init__(
        self,
        base_url: str | None,
        token: str | None,
        token_file: str | os.PathLike[str] | None,
        connect_timeout_s: float,
        timeout_s: float | None,
        ssl_context: ssl.SSLContext | None,
    ) -> None:
        url = (base_url if base_url is not None else os.environ.get("HSBX_URL") or DEFAULT_URL).rstrip("/")
        parts = urlsplit(url)
        try:
            port = parts.port
        except ValueError:
            raise ValueError("base_url: bad port") from None
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("base_url must be http://host[:port] or https://host[:port]")
        if "@" in parts.netloc:
            raise ValueError("base_url must not hold credentials; pass token")
        if parts.query or parts.fragment or re.search(r"[\x00-\x20\x7f-\uffff]", url):
            raise ValueError("base_url must not have a query, a fragment, spaces or non-ASCII characters")
        self.base_url = url
        self.https = parts.scheme == "https"
        self.host = parts.hostname
        self.port = port or (443 if self.https else 80)
        self.prefix = parts.path
        self.connect_timeout_s = connect_timeout_s
        self.timeout_s = timeout_s
        # `http` never speaks TLS, whatever context is given.
        self.ssl_context = (ssl_context or ssl.create_default_context()) if self.https else None
        self._token = _Token(_find_token(token, token_file))

    def __repr__(self) -> str:
        return f"base_url={self.base_url!r}, token=<redacted>"

    @property
    def host_header(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == (443 if self.https else 80) else f"{host}:{self.port}"

    def redact(self, text: str) -> str:
        return text.replace(self._token.reveal(), "<redacted>")

    def headers(self, r: Request) -> dict[str, str]:
        h = {
            "Accept": r.accept,
            "Authorization": f"Bearer {self._token.reveal()}",
            "Connection": "close",
            "User-Agent": f"home-sandbox-python/{VERSION}",
        }
        if r.body is not None:
            h["Content-Type"] = r.content_type
        if r.body is not None or r.method != "GET":
            h["Content-Length"] = str(len(r.body or b""))
        return h

    def wait(self, r: Request) -> float | None:
        """How long one read or write of `r` may take."""
        return self.timeout_s if isinstance(r.timeout_s, Unset) else r.timeout_s


@dataclass
class Request:
    """One request, the same for both transports."""

    method: str
    path: str
    query: list[tuple[str, str]] = field(default_factory=list)
    body: bytes | None = field(default=None, repr=False)
    content_type: str = "application/json"
    accept: str = "application/json"
    timeout_s: float | None | Unset = UNSET

    @property
    def target(self) -> str:
        return self.path + ("?" + urlencode(self.query, quote_via=quote) if self.query else "")


def segment(value: object, what: str = "id") -> str:
    """`value` as one path segment. `.` and `..` survive percent-encoding and would name another route."""
    s = str(value)
    if s in ("", ".", ".."):
        raise ValueError(f"not a valid {what}: {s!r}")
    return quote(s, safe="")


def json_body(value: Mapping[str, Any]) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def parse_object(data: bytes, what: str) -> dict[str, Any]:
    try:
        v = json.loads(data)
    except ValueError:
        raise errors.ProtocolError(f"{what} is not JSON") from None
    if not isinstance(v, dict):
        raise errors.ProtocolError(f"{what} is not a JSON object")
    return v


def status_error(cfg: Config, status: int, body: bytes) -> errors.ApiError:
    """The error of an error status, from ``{"error": {"code", "message", ...}}``, ``{"error": "code", "message"}``
    or anything else."""
    text = cfg.redact(body.decode("utf-8", "replace"))
    try:
        v = json.loads(text)
    except ValueError:
        v = None
    fields: dict[str, Any] = {}
    if isinstance(v, dict):
        if isinstance(v.get("error"), dict):
            fields = dict(v["error"])
        elif isinstance(v.get("error"), str):
            fields = {k: x for k, x in v.items() if k != "error"}
            fields["code"] = v["error"]
    code, message = fields.pop("code", None), fields.pop("message", None)
    if not isinstance(code, str):
        code = f"http_{status}"
    if not isinstance(message, str):
        message = "" if fields or v is not None else text.strip()[:300]
    return errors.api_error(status, code, message, fields)


def event_error(event: Mapping[str, Any]) -> errors.ApiError:
    """The error an ``error`` event tells of."""
    extra = {k: v for k, v in event.items() if k not in ("type", "code", "message")}
    return errors.api_error(0, str(event.get("code") or "stream_failed"), str(event.get("message") or ""), extra)


# ---- Streams


class NdjsonDecoder:
    """Bytes in, one JSON object per line out."""

    def __init__(self) -> None:
        self._buf = bytearray()

    def feed(self, data: bytes) -> Iterator[dict[str, Any]]:
        self._buf += data
        while True:
            end = self._buf.find(b"\n")
            if end < 0:
                break
            line = bytes(self._buf[:end]).strip()
            del self._buf[: end + 1]
            if line:
                yield parse_object(line, "a line of the stream")
        if len(self._buf) > MAX_LINE:
            raise errors.ProtocolError("a line of the stream is too long")


class SseDecoder:
    """Bytes in, the JSON object of each Server-Sent Event out. Comments are skipped, `data:` lines joined; an event
    whose object has no `type` gets the event's name."""

    def __init__(self) -> None:
        self._buf = bytearray()
        self._skip_lf = False
        self._first = True
        self._data: list[bytes] = []
        self._size = 0
        self._event = b""

    def feed(self, data: bytes) -> Iterator[dict[str, Any]]:
        self._buf += data
        while self._buf:
            if self._skip_lf:
                self._skip_lf = False
                if self._buf[:1] == b"\n":
                    del self._buf[:1]
                    continue
            m = re.search(rb"[\r\n]", self._buf)
            if m is None:
                break
            line = bytes(self._buf[: m.start()])
            # A line may end in CR LF, LF or CR alone; the LF of a CR LF may still be on its way.
            self._skip_lf = m.group() == b"\r"
            del self._buf[: m.end()]
            if self._first:
                self._first = False
                line = line[3:] if line.startswith(b"\xef\xbb\xbf") else line
            event = self._line(line)
            if event is not None:
                yield event
        if len(self._buf) + self._size > MAX_LINE:
            raise errors.ProtocolError("an event of the stream is too long")

    def _line(self, line: bytes) -> dict[str, Any] | None:
        if not line:
            data, name = self._data, self._event
            self._data, self._event, self._size = [], b"", 0
            if not data:
                return None
            v = parse_object(b"\n".join(data), "an event of the stream")
            if name:
                v.setdefault("type", name.decode("utf-8", "replace"))
            return v
        key, _, value = line.partition(b":")
        value = value[1:] if value.startswith(b" ") else value
        if key == b"data":
            self._data.append(value)
            self._size += len(value)
        elif key == b"event":
            self._event = value
        return None


class EventDecoder(Generic[E]):
    """The events of one stream up to its last one: every stream of the API says how it ends."""

    def __init__(self, decoder: NdjsonDecoder | SseDecoder, last: frozenset[str], make: Callable[[Any], E]) -> None:
        self._decoder, self._last, self._make = decoder, last, make
        self.done = False

    def feed(self, data: bytes) -> list[E]:
        out: list[E] = []
        for v in self._decoder.feed(data):
            out.append(self._make(v))
            if v.get("type") in self._last:
                self.done = True
                break
        return out


def cut_short() -> errors.ConnectionError:
    return errors.ConnectionError("the stream ended before its last event")


# ---- The blocking transport


class Response:
    """An answer with a body still to read. Any failure closes the connection."""

    def __init__(self, cfg: Config, conn: http.client.HTTPConnection, r: http.client.HTTPResponse) -> None:
        self._cfg, self._conn, self._r = cfg, conn, r
        self.status = r.status

    def header(self, name: str) -> str | None:
        return self._r.getheader(name)

    def _guard(self, read: Callable[[], bytes]) -> bytes:
        try:
            return read()
        except BaseException as e:
            self.close()
            if isinstance(e, Exception):
                raise failure(self._cfg, e) from None
            raise

    def chunk(self) -> bytes:
        """The next bytes as soon as there are any; empty at the end."""
        return self._guard(lambda: self._r.read1(CHUNK))

    def head(self, n: int) -> bytes:
        return self._guard(lambda: self._r.read(n))

    def read(self) -> bytes:
        data = self._guard(self._r.read)
        self.close()
        return data

    def close(self) -> None:
        self._r.close()
        self._conn.close()


def failure(cfg: Config, e: Exception) -> errors.HomeSandboxError:
    """What the exception of a socket, TLS or http.client means here."""
    if isinstance(e, errors.HomeSandboxError):
        return e
    if isinstance(e, TimeoutError):
        return errors.TimeoutError("home-sandboxd did not answer in time")
    if isinstance(e, (OSError, http.client.IncompleteRead)):
        return errors.ConnectionError(cfg.redact(f"the connection to {cfg.base_url} failed: {e}"))
    return errors.ProtocolError(cfg.redact(f"the answer is not HTTP: {type(e).__name__}"))


class Transport:
    """One connection per request. Redirects are not followed and proxy variables not read, so the token goes to
    `base_url` and nowhere else."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg

    def open(self, r: Request) -> Response:
        """Sends `r`; its answer when the status is 2xx, else raises its error."""
        cfg = self.cfg
        conn: http.client.HTTPConnection
        if cfg.https:
            conn = http.client.HTTPSConnection(cfg.host, cfg.port, timeout=cfg.connect_timeout_s,
                                               context=cfg.ssl_context)
        else:
            conn = http.client.HTTPConnection(cfg.host, cfg.port, timeout=cfg.connect_timeout_s)
        try:
            try:
                conn.connect()
            except TimeoutError:
                raise errors.TimeoutError(f"no connection to {cfg.base_url} in {cfg.connect_timeout_s} s") from None
            conn.sock.settimeout(cfg.wait(r))
            refused: OSError | None = None
            try:
                conn.request(r.method, cfg.prefix + r.target, body=r.body, headers=cfg.headers(r))
            except (BrokenPipeError, ConnectionResetError) as e:
                # A daemon that refuses a large body answers before it has read it: that answer counts. Over TLS it
                # may be lost, for OpenSSL may read nothing after a failed write; the asyncio client does get it.
                refused = e
            try:
                raw = conn.getresponse()
            except Exception as e:
                raise (refused or e) from None
        except BaseException as e:
            conn.close()
            if isinstance(e, Exception):
                raise failure(cfg, e) from None
            raise
        resp = Response(cfg, conn, raw)
        if not 200 <= resp.status < 300:
            body = resp.head(MAX_ERROR_BODY)
            resp.close()
            raise status_error(cfg, resp.status, body)
        return resp

    def bytes(self, r: Request) -> bytes:
        return self.open(r).read()

    def json(self, r: Request) -> Any:
        return parse_object(self.bytes(r), "the answer")


class EventStream(Generic[E]):
    """An iterator over the events of an open stream. It ends after the stream's last event; leaving early, close it
    (or use it in a ``with`` statement)."""

    def __init__(self, resp: Response, decoder: EventDecoder[E]) -> None:
        self._resp, self._decoder = resp, decoder
        self._queue: deque[E] = deque()
        self._closed = False

    def __iter__(self) -> EventStream[E]:
        return self

    def __next__(self) -> E:
        while not self._queue:
            if self._closed or self._decoder.done:
                self.close()
                raise StopIteration
            try:
                data = self._resp.chunk()
                if not data:
                    raise cut_short()
                self._queue.extend(self._decoder.feed(data))
            except BaseException:
                self.close()
                raise
        return self._queue.popleft()

    def close(self) -> None:
        self._closed = True
        self._queue.clear()
        self._resp.close()

    def __enter__(self) -> EventStream[E]:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        resp = getattr(self, "_resp", None)
        if resp is not None:
            resp.close()
