"""The asyncio client: :class:`AsyncHomeSandboxClient` and :class:`AsyncSandbox`, with the methods of the blocking one.

Its HTTP/1.1 is its own: the standard library has no asynchronous one. So is its connection, a socket and not an
``asyncio`` stream: a stream whose write fails throws away what the daemon had already answered.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import socket
import ssl
import time
from collections import deque
from typing import Any, Awaitable, Callable, Generic, Mapping, Sequence, TypeVar

from . import _requests as rq, errors
from ._transport import (
    CHUNK,
    MAX_ERROR_BODY,
    UNSET,
    Config,
    E,
    EventDecoder,
    Request,
    Unset,
    cut_short,
    parse_object,
    status_error,
)
from .client import _POLL_S, Timeout
from .errors import HomeSandboxError, NotFoundError
from .types import (
    BaseBuildResult,
    BaseGcResult,
    BaseList,
    BulkKillResult,
    Destroyed,
    Endpoint,
    EndpointRevoked,
    ExecEvent,
    ExecResult,
    FileEntry,
    FileList,
    FileReadResult,
    FileRemoved,
    FileWatchEvent,
    Health,
    Process,
    ProcessDeleted,
    ProcessList,
    ProcessOutputEvent,
    ProcessSignalResult,
    ProcessStdinResult,
    RebaseResult,
    SandboxCount,
    SandboxInfo,
    SandboxList,
    SandboxStateResult,
    SignalResult,
    TokenCreated,
    TokenList,
    TokenRevoked,
    WarmBaseList,
    WarmDeleted,
    WarmSaveResult,
)

_log = logging.getLogger("home_sandbox")
_T = TypeVar("_T")
_MAX_HEAD = 64 * 1024


class AsyncResponse:
    """An answer with a body still to read. Any failure closes the connection."""

    def __init__(self, conn: _Connection, status: int, headers: dict[str, str]) -> None:
        self._conn, self.status, self._headers = conn, status, headers
        self._left: int | None = None
        self._chunked = False
        self._done = False
        coding = headers.get("transfer-encoding")
        length = headers.get("content-length")
        if coding is not None:
            if coding.strip().lower() != "chunked":
                raise errors.ProtocolError("the answer has an unknown transfer coding")
            self._chunked, self._left = True, 0
        elif length is not None:
            if not re.fullmatch(r"[0-9]{1,18}", length):
                raise errors.ProtocolError("the answer has a bad Content-Length")
            self._left = int(length)
        if status in (204, 304):
            self._done = True

    def header(self, name: str) -> str | None:
        return self._headers.get(name.lower())

    async def chunk(self) -> bytes:
        """The next bytes as soon as there are any; empty at the end."""
        try:
            return await self._chunk()
        except BaseException:
            self.close()
            raise

    async def _chunk(self) -> bytes:
        if self._done:
            return b""
        if self._chunked and self._left == 0:
            size = (await self._conn.line()).split(b";", 1)[0].strip()
            if not re.fullmatch(rb"[0-9A-Fa-f]{1,15}", size):
                raise errors.ProtocolError("the answer has a bad chunk size")
            self._left = int(size, 16)
            if self._left == 0:
                while await self._conn.line():
                    pass  # trailers
        if self._left == 0:
            self._done = True
            return b""
        data = await self._conn.some(CHUNK if self._left is None else min(CHUNK, self._left))
        if not data:
            if self._left is None:
                self._done = True
                return b""
            raise errors.ConnectionError("the connection closed in the middle of the answer")
        if self._left is not None:
            self._left -= len(data)
            if self._chunked and self._left == 0 and await self._conn.line():
                raise errors.ProtocolError("the answer has a bad chunk")
        return data

    async def read(self, limit: int | None = None) -> bytes:
        out = bytearray()
        while limit is None or len(out) < limit:
            data = await self.chunk()
            if not data:
                break
            out += data
        self.close()
        return bytes(out)

    def close(self) -> None:
        self._done = True
        self._conn.close()


class _Connection:
    """One socket, with TLS on top for ``https``. One task at a time sends or reads; any may close it."""

    def __init__(self, cfg: Config, sock: socket.socket, wait_s: float | None) -> None:
        self._cfg, self._sock, self._wait_s = cfg, sock, wait_s
        self._loop = asyncio.get_running_loop()
        self._buf = bytearray()
        self._busy = self._closed = False
        self._tls: ssl.SSLObject | None = None
        self._tls_in, self._tls_out = ssl.MemoryBIO(), ssl.MemoryBIO()

    @classmethod
    async def open(cls, cfg: Config, wait_s: float | None) -> _Connection:
        loop = asyncio.get_running_loop()
        failed = OSError("the host has no address")
        try:
            # The loop looks names up in its default executor. An address must not wait for a free thread there.
            found = socket.getaddrinfo(cfg.host, cfg.port, type=socket.SOCK_STREAM, flags=socket.AI_NUMERICHOST)
        except socket.gaierror:
            found = await loop.getaddrinfo(cfg.host, cfg.port, type=socket.SOCK_STREAM)
        for family, kind, proto, _, address in found:
            try:
                sock = socket.socket(family, kind, proto)
            except OSError as e:
                failed = e
                continue
            try:
                sock.setblocking(False)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                await loop.sock_connect(sock, address)
            except OSError as e:
                sock.close()
                failed = e
                continue
            except BaseException:
                sock.close()
                raise
            conn = cls(cfg, sock, wait_s)
            try:
                if cfg.ssl_context is not None:
                    conn._tls = cfg.ssl_context.wrap_bio(conn._tls_in, conn._tls_out, server_hostname=cfg.host)
                    await conn._tls_do(conn._tls.do_handshake)
            except BaseException:
                conn.close()
                raise
            return conn
        raise failed

    async def _io(self, what: Awaitable[_T]) -> _T:
        self._busy = True
        try:
            return await asyncio.wait_for(what, self._wait_s)
        except (asyncio.TimeoutError, TimeoutError):
            raise errors.TimeoutError("home-sandboxd did not answer in time") from None
        except OSError as e:
            raise _broken(self._cfg, e) from None
        finally:
            self._busy = False
            if self._closed:
                self._sock.close()

    async def _tls_do(self, step: Callable[[], _T]) -> _T:
        """`step` of the TLS object, with the bytes it wants to send and to receive."""
        while True:
            try:
                return step()
            except ssl.SSLWantReadError:
                pass
            finally:
                if self._tls_out.pending:
                    await self._loop.sock_sendall(self._sock, self._tls_out.read())
            data = await self._loop.sock_recv(self._sock, CHUNK)
            if data:
                self._tls_in.write(data)
            else:
                self._tls_in.write_eof()

    async def _send(self, data: bytes) -> None:
        tls = self._tls
        if tls is None:
            return await self._loop.sock_sendall(self._sock, data)
        left = memoryview(data)
        while left:
            piece = left[:CHUNK]
            left = left[await self._tls_do(lambda: tls.write(piece)):]

    async def _recv(self) -> bytes:
        tls = self._tls
        if tls is None:
            return await self._loop.sock_recv(self._sock, CHUNK)
        try:
            return await self._tls_do(lambda: tls.read(CHUNK))
        except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
            return b""

    async def send(self, data: bytes) -> None:
        """When this fails, what the daemon sent before can still be read."""
        self._still_open()
        await self._io(self._send(data))

    async def _more(self) -> bool:
        self._still_open()
        data = await self._io(self._recv())
        self._buf += data
        return bool(data)

    async def some(self, n: int) -> bytes:
        if not self._buf:
            await self._more()
        data = bytes(self._buf[:n])
        del self._buf[:n]
        return data

    async def line(self) -> bytes:
        seen = 0
        while True:
            end = self._buf.find(b"\n", seen)
            if (end if end >= 0 else len(self._buf)) > _MAX_HEAD:
                raise errors.ProtocolError("a line of the answer's framing is too long")
            if end >= 0:
                line = bytes(self._buf[:end])
                del self._buf[:end + 1]
                return line.rstrip(b"\r")
            seen = len(self._buf)
            if not await self._more():
                raise errors.ConnectionError("the connection closed in the middle of the answer")

    def _still_open(self) -> None:
        if self._closed:
            raise errors.ConnectionError("the connection was closed")
        if self._busy:
            # The event loop has one waiter per socket and direction: a second one would silently replace the first.
            raise RuntimeError("another task is using this connection")

    def close(self) -> None:
        # Nothing is left to say: the request asked for `Connection: close` and its answer was read or given up.
        self._closed = True
        if not self._busy:
            self._sock.close()
            return
        # Another task waits on the socket. This wakes it, and it closes the socket: the event loop still watches it.
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def _broken(cfg: Config, e: Exception) -> errors.ConnectionError:
    return errors.ConnectionError(cfg.redact(f"the connection to {cfg.base_url} failed: {e}"))


class AsyncTransport:
    """One connection per request. Redirects are not followed and proxy variables not read, so the token goes to
    `base_url` and nowhere else."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg

    async def open(self, r: Request) -> AsyncResponse:
        """Sends `r`; its answer when the status is 2xx, else raises its error."""
        cfg = self.cfg
        try:
            conn = await asyncio.wait_for(_Connection.open(cfg, cfg.wait(r)), cfg.connect_timeout_s)
        except (asyncio.TimeoutError, TimeoutError):
            raise errors.TimeoutError(f"no connection to {cfg.base_url} in {cfg.connect_timeout_s} s") from None
        except OSError as e:
            raise _broken(cfg, e) from None
        try:
            headers = {"Host": cfg.host_header, **cfg.headers(r)}
            head = f"{r.method} {cfg.prefix}{r.target} HTTP/1.1\r\n"
            head += "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
            refused: errors.ConnectionError | None = None
            try:
                await conn.send(head.encode("ascii") + (r.body or b""))
            except errors.ConnectionError as e:
                refused = e  # A daemon that refuses a large body answers before it has read it: that answer counts.
            try:
                resp = await self._head(conn)
            except errors.HomeSandboxError as e:
                raise (refused or e) from None
        except BaseException:
            conn.close()
            raise
        if not 200 <= resp.status < 300:
            raise status_error(cfg, resp.status, (await resp.read(MAX_ERROR_BODY))[:MAX_ERROR_BODY])
        return resp

    @staticmethod
    async def _head(conn: _Connection) -> AsyncResponse:
        while True:
            m = re.match(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: |$)", await conn.line())
            if m is None:
                raise errors.ProtocolError("the answer is not HTTP")
            headers: dict[str, str] = {}
            size = 0
            while True:
                line = await conn.line()
                if not line:
                    break
                size += len(line)
                name, colon, value = line.partition(b":")
                if not colon or size > _MAX_HEAD:
                    raise errors.ProtocolError("the answer has a bad header")
                k, v = name.decode("latin-1").lower(), value.decode("latin-1").strip()
                if k == "content-length" and headers.get(k, v) != v:
                    raise errors.ProtocolError("the answer has two lengths")
                headers[k] = v
            status = int(m.group(1))
            if status >= 200:
                return AsyncResponse(conn, status, headers)

    async def bytes(self, r: Request) -> bytes:
        return await (await self.open(r)).read()

    async def json(self, r: Request) -> Any:
        return parse_object(await self.bytes(r), "the answer")


class AsyncEventStream(Generic[E]):
    """An asynchronous iterator over the events of a stream, opened when the first is asked for. It ends after the
    stream's last event; leaving early, close it (or use it in an ``async with`` statement). One task at a time reads it;
    any may close it."""

    def __init__(self, http: AsyncTransport, request: Request, decoder: EventDecoder[E]) -> None:
        self._http, self._request, self._decoder = http, request, decoder
        self._opening: asyncio.Task[AsyncResponse] | None = None
        self._stopping: asyncio.Task[None] | None = None
        self._resp: AsyncResponse | None = None
        self._queue: deque[E] = deque()
        self._reading = self._closed = False

    def __aiter__(self) -> AsyncEventStream[E]:
        return self

    async def __anext__(self) -> E:
        while not self._queue:
            if self._closed or self._decoder.done:
                await self.aclose()
                raise StopAsyncIteration
            if self._reading:
                raise RuntimeError("another task is reading this stream")  # which goes on
            self._reading = True
            try:
                if self._resp is None:
                    self._resp = await self._open()
                data = await self._resp.chunk()
                if not data:
                    raise cut_short()
                self._queue.extend(self._decoder.feed(data))
            except BaseException:
                await self.aclose()
                raise
            finally:
                self._reading = False
        return self._queue.popleft()

    async def _open(self) -> AsyncResponse:
        # A task of its own, for aclose() to cancel. wait() does not raise when that happens, so a CancelledError here is
        # always the caller's own.
        self._opening = asyncio.ensure_future(self._http.open(self._request))
        await asyncio.wait({self._opening})
        if self._closed:
            raise errors.ConnectionError("the stream was closed")
        return self._opening.result()

    async def aclose(self) -> None:
        self._closed = True
        self._queue.clear()
        opening = self._opening
        if opening is None:
            return
        if self._stopping is None:
            if opening.done():
                return self._close_answer(opening)
            # A task of its own, which goes on when the caller is cancelled: anyio cancels again at every step of the loop.
            self._stopping = asyncio.ensure_future(self._stop(opening))
        await asyncio.shield(self._stopping)

    async def _stop(self, opening: asyncio.Task[AsyncResponse]) -> None:
        while not opening.done():
            opening.cancel()
            # Again if need be: before Python 3.12, wait_for() drops a cancellation that comes as its work ends.
            await asyncio.wait({opening}, timeout=0.1)
        self._close_answer(opening)

    @staticmethod
    def _close_answer(opening: asyncio.Task[AsyncResponse]) -> None:
        if not opening.cancelled() and opening.exception() is None:
            opening.result().close()

    async def __aenter__(self) -> AsyncEventStream[E]:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()


class AsyncHomeSandboxClient:
    """A client of one home-sandboxd.

    ``base_url``: the argument, else ``HSBX_URL``, else ``http://127.0.0.1:7420``. The token: ``token``, else
    ``HSBX_TOKEN``, else ``token_file``, else the file ``HSBX_TOKEN_FILE`` names. It never appears in an error or a
    ``repr``. Every request has a connection of its own, so there is nothing to close and tasks may share a client.
    """

    def __init__(
        self,
        base_url: str | None = None,
        token: str | None = None,
        *,
        token_file: str | os.PathLike[str] | None = None,
        connect_timeout_s: float = 5.0,
        timeout_s: float | None = 60.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._cfg = Config(base_url, token, token_file, connect_timeout_s, timeout_s, ssl_context)
        self._http = AsyncTransport(self._cfg)
        self.sandboxes = AsyncSandboxes(self)
        self.bases = AsyncBases(self)
        self.warm_bases = AsyncWarmBases(self)
        self.tokens = AsyncTokens(self)

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self._cfg!r})"

    @property
    def base_url(self) -> str:
        return self._cfg.base_url

    async def health(self, *, request_timeout_s: Timeout = UNSET) -> Health:
        """The daemon's state; ``ok`` when it can admit a sandbox right now."""
        return await self._http.json(rq.health(request_timeout_s))

    async def metrics(self, *, request_timeout_s: Timeout = UNSET) -> str:
        """The host's metrics as OpenMetrics text."""
        return (await self._http.bytes(rq.metrics(request_timeout_s))).decode("utf-8", "replace")

    def attach(self, sandbox: str) -> AsyncSandbox:
        """A handle on a sandbox that exists, by id or name. Asks the daemon nothing."""
        return AsyncSandbox(self, sandbox)

    def sandbox(
        self,
        base: str | None = None,
        *,
        from_warm: str | None = None,
        vcpu: int | None = None,
        mem_mib: int | None = None,
        disk_gib: int | None = None,
        labels: Mapping[str, str] | None = None,
        name: str | None = None,
        isolated: bool | None = None,
        ttl_s: int | None = None,
        inbound: str | None = None,
        keep: bool = False,
        wait_timeout_s: float = 300.0,
    ) -> AsyncSandboxContext:
        """``async with client.sandbox("dev") as sb:``: a new ephemeral sandbox, running inside the block and destroyed after
        it unless ``keep``. ``base`` is ``dev`` when neither it nor ``from_warm`` is given."""
        create = rq.create(base, from_warm, False, UNSET, vcpu=vcpu, mem_mib=mem_mib, disk_gib=disk_gib,
                           labels=None if labels is None else dict(labels), name=name, isolated=isolated, ttl_s=ttl_s,
                           inbound=inbound)
        return AsyncSandboxContext(self, create, keep, wait_timeout_s)


class AsyncSandboxContext:
    """What :meth:`AsyncHomeSandboxClient.sandbox` returns."""

    def __init__(self, client: AsyncHomeSandboxClient, create: Any, keep: bool, wait_timeout_s: float) -> None:
        self._client, self._create, self._keep, self._wait_timeout_s = client, create, keep, wait_timeout_s
        self._sandbox: AsyncSandbox | None = None

    async def __aenter__(self) -> AsyncSandbox:
        sb = AsyncSandbox(self._client, rq.new_id(await self._client._http.json(self._create)))
        try:
            await sb.wait_running(timeout_s=self._wait_timeout_s)
        except BaseException:
            # Never handed out, so not kept either.
            await self._destroy(sb, quiet=True)
            raise
        self._sandbox = sb
        return sb

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        sb, self._sandbox = self._sandbox, None
        if sb is not None and not self._keep:
            await self._destroy(sb, quiet=exc_type is not None)

    async def _destroy(self, sb: AsyncSandbox, quiet: bool) -> None:
        """Gone already is fine. With `quiet`, a failure is logged: the exception on its way matters more."""
        try:
            await sb.delete()
        except NotFoundError:
            pass
        except HomeSandboxError as e:
            if not quiet:
                raise
            _log.warning("sandbox %s was not destroyed: %s", sb.id, e)


class AsyncSandbox:
    """A handle on one sandbox: ``id`` is what every request names it by (its id, or the name given to ``attach``)."""

    def __init__(self, client: AsyncHomeSandboxClient, sandbox: str) -> None:
        rq.sandbox_path(sandbox)
        self._client = client
        self._http = client._http
        self.id = sandbox
        self.files = AsyncFiles(self)
        self.processes = AsyncProcesses(self)

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.id!r})"

    # -- lifecycle

    async def info(self, *, request_timeout_s: Timeout = UNSET) -> SandboxInfo:
        return await self._client.sandboxes.get(self, request_timeout_s=request_timeout_s)

    async def wait_running(self, *, timeout_s: float = 300.0) -> SandboxInfo:
        """Waits until a starting sandbox runs; raises when it stopped or failed instead, or after ``timeout_s``."""
        end = time.monotonic() + timeout_s
        while True:
            info = await self.info()
            if rq.is_running(info):
                return info
            left = end - time.monotonic()
            if left <= 0:
                raise rq.not_running(self.id, timeout_s)
            await asyncio.sleep(min(_POLL_S, left))

    async def update(
        self,
        *,
        persistent: bool | Unset = UNSET,
        labels: Mapping[str, str] | Unset = UNSET,
        ttl_s: int | None | Unset = UNSET,
        name: str | None | Unset = UNSET,
        request_timeout_s: Timeout = UNSET,
    ) -> SandboxInfo:
        return await self._client.sandboxes.update(self, persistent=persistent, labels=labels, ttl_s=ttl_s, name=name,
                                             request_timeout_s=request_timeout_s)

    async def stop(self, *, request_timeout_s: Timeout = UNSET) -> SandboxStateResult:
        return await self._client.sandboxes.stop(self, request_timeout_s=request_timeout_s)

    async def kill(self, *, request_timeout_s: Timeout = UNSET) -> SandboxStateResult:
        return await self._client.sandboxes.kill(self, request_timeout_s=request_timeout_s)

    async def resume(
        self, *, wait: bool = True, wait_timeout_s: float = 300.0, request_timeout_s: Timeout = UNSET
    ) -> SandboxInfo | SandboxStateResult:
        return await self._client.sandboxes.resume(self, wait=wait, wait_timeout_s=wait_timeout_s,
                                             request_timeout_s=request_timeout_s)

    async def rebase(self, *, to: str, in_place: bool = False, request_timeout_s: Timeout = UNSET) -> RebaseResult:
        return await self._client.sandboxes.rebase(self, to=to, in_place=in_place, request_timeout_s=request_timeout_s)

    async def delete(self, *, force: bool = False, request_timeout_s: Timeout = UNSET) -> Destroyed:
        return await self._client.sandboxes.delete(self, force=force, request_timeout_s=request_timeout_s)

    # -- exec

    async def exec(
        self,
        cmd: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        timeout_s: int | None = None,
        stdin: bytes | str | None = None,
        request_timeout_s: Timeout = UNSET,
    ) -> ExecResult:
        """Runs a command to its end and returns all of its output. A non-zero exit code is a result, not an error;
        :class:`ApiError` when the command could not be run or its sandbox went away. ``timeout_s`` is the command's
        own limit (the daemon's default is an hour): it is killed then and ``timed_out`` is set."""
        out = rq.ExecCollector()
        async with self.exec_stream(cmd, env=env, cwd=cwd, timeout_s=timeout_s, stdin=stdin,
                              request_timeout_s=request_timeout_s) as events:
            async for e in events:
                out.add(e)
        assert out.result is not None  # the stream ended with `exit`: `error` and a cut stream raise
        return out.result

    def exec_stream(
        self,
        cmd: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        timeout_s: int | None = None,
        stdin: bytes | str | None = None,
        request_timeout_s: Timeout = UNSET,
    ) -> AsyncEventStream[ExecEvent]:
        """A command's events as they come, the last one ``exit`` or ``error``. Closing the stream early kills the
        command."""
        r = rq.exec_stream(self.id, cmd, env, cwd, timeout_s, stdin, request_timeout_s)
        return AsyncEventStream(self._http, r, rq.exec_events())

    async def signal_exec(self, exec_id: str, signal: int, *, request_timeout_s: Timeout = UNSET) -> SignalResult:
        """Signals a running WebSocket exec, the only kind with an ``exec_id``."""
        return await self._http.json(rq.signal_exec(self.id, exec_id, signal, request_timeout_s))

    # -- archives and endpoints

    async def sync(self, *, path: str | None = None, request_timeout_s: Timeout = UNSET) -> bytes:
        """The running sandbox's workspace (or ``path`` in the guest) as a tar archive."""
        resp = await self._http.open(rq.archive(self.id, "sync", path, request_timeout_s))
        return rq.check_sync(await resp.read(), resp.header("X-Sync-Bytes"))

    async def export(self, *, path: str | None = None, request_timeout_s: Timeout = UNSET) -> bytes:
        """The workspace of a running or stopped sandbox (or ``path`` in it) as a zstd-compressed tar archive."""
        return await self._http.bytes(rq.archive(self.id, "export", path, request_timeout_s))

    async def open_endpoint(self, port: int, *, public: bool = False, request_timeout_s: Timeout = UNSET) -> Endpoint:
        """An HTTPS URL for a port of the sandbox. A private one holds its key: treat the URL as a secret."""
        return await self._http.json(rq.open_endpoint(self.id, port, public, request_timeout_s))

    async def revoke_endpoint(
        self, port: int, *, public: bool = False, request_timeout_s: Timeout = UNSET
    ) -> EndpointRevoked:
        """Closes the private (or the public) endpoint of a port; ``was_open`` tells whether there was one."""
        return await self._http.json(rq.revoke_endpoint(self.id, port, public, request_timeout_s))


def _ref(sandbox: str | AsyncSandbox) -> str:
    return sandbox.id if isinstance(sandbox, AsyncSandbox) else sandbox


class AsyncSandboxes:
    """``client.sandboxes``. ``sandbox`` is an id, a name or a :class:`AsyncSandbox`."""

    def __init__(self, client: AsyncHomeSandboxClient) -> None:
        self._client, self._http = client, client._http

    async def create(
        self,
        base: str | None = None,
        *,
        from_warm: str | None = None,
        vcpu: int | None = None,
        mem_mib: int | None = None,
        disk_gib: int | None = None,
        labels: Mapping[str, str] | None = None,
        name: str | None = None,
        persistent: bool = False,
        isolated: bool | None = None,
        isolate_scrub_extra: Sequence[str] | None = None,
        isolate_preserve: Sequence[str] | None = None,
        ttl_s: int | None = None,
        inbound: str | None = None,
        thread: str | None = None,
        project: str | None = None,
        wait: bool = True,
        wait_timeout_s: float = 300.0,
        request_timeout_s: Timeout = UNSET,
    ) -> AsyncSandbox:
        """Creates a sandbox on ``base`` (``dev`` by default) or from the warm base ``from_warm``, and waits until it
        runs unless ``wait`` is false. When that wait fails the sandbox is not destroyed."""
        r = rq.create(base, from_warm, persistent, request_timeout_s, vcpu=vcpu, mem_mib=mem_mib, disk_gib=disk_gib,
                      labels=None if labels is None else dict(labels), name=name, isolated=isolated,
                      isolate_scrub_extra=None if isolate_scrub_extra is None else list(isolate_scrub_extra),
                      isolate_preserve=None if isolate_preserve is None else list(isolate_preserve), ttl_s=ttl_s,
                      inbound=inbound, thread=thread, project=project)
        sb = AsyncSandbox(self._client, rq.new_id(await self._http.json(r)))
        if wait:
            await sb.wait_running(timeout_s=wait_timeout_s)
        return sb

    async def get(self, sandbox: str | AsyncSandbox, *, request_timeout_s: Timeout = UNSET) -> SandboxInfo:
        return await self._http.json(rq.get(_ref(sandbox), request_timeout_s))

    async def list(
        self,
        *,
        state: str | None = None,
        persistent: bool | None = None,
        base: str | None = None,
        name: str | None = None,
        labels: Mapping[str, str] | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        request_timeout_s: Timeout = UNSET,
    ) -> SandboxList:
        """One page of sandboxes; ``cursor`` is the ``next`` of the page before."""
        return await self._http.json(rq.list_sandboxes(state, persistent, base, name, labels, limit, cursor,
                                                 request_timeout_s))

    async def count(self, *, request_timeout_s: Timeout = UNSET) -> SandboxCount:
        return await self._http.json(rq.count(request_timeout_s))

    async def update(
        self,
        sandbox: str | AsyncSandbox,
        *,
        persistent: bool | Unset = UNSET,
        labels: Mapping[str, str] | Unset = UNSET,
        ttl_s: int | None | Unset = UNSET,
        name: str | None | Unset = UNSET,
        request_timeout_s: Timeout = UNSET,
    ) -> SandboxInfo:
        """Changes what is given; None clears ``ttl_s`` or ``name``."""
        return await self._http.json(rq.update(_ref(sandbox), request_timeout_s, persistent=persistent,
                                         labels=labels if isinstance(labels, Unset) else dict(labels), ttl_s=ttl_s,
                                         name=name))

    async def stop(self, sandbox: str | AsyncSandbox, *, request_timeout_s: Timeout = UNSET) -> SandboxStateResult:
        """Stops it gracefully; its disk stays for ``resume``."""
        return await self._http.json(rq.verb(_ref(sandbox), "stop", request_timeout_s))

    async def kill(self, sandbox: str | AsyncSandbox, *, request_timeout_s: Timeout = UNSET) -> SandboxStateResult:
        """Cuts its power; its disk stays for ``resume``."""
        return await self._http.json(rq.verb(_ref(sandbox), "kill", request_timeout_s))

    async def resume(
        self,
        sandbox: str | AsyncSandbox,
        *,
        wait: bool = True,
        wait_timeout_s: float = 300.0,
        request_timeout_s: Timeout = UNSET,
    ) -> SandboxInfo | SandboxStateResult:
        """Boots a stopped sandbox again. Returns the running sandbox, or with ``wait=False`` its id and state."""
        started: SandboxStateResult = await self._http.json(rq.verb(_ref(sandbox), "resume", request_timeout_s))
        if not wait:
            return started
        return await AsyncSandbox(self._client, rq.new_id(started)).wait_running(timeout_s=wait_timeout_s)

    async def rebase(
        self, sandbox: str | AsyncSandbox, *, to: str, in_place: bool = False, request_timeout_s: Timeout = UNSET
    ) -> RebaseResult:
        """Moves a stopped persistent sandbox onto the base ``to``: its workspace, or with ``in_place`` its disk."""
        return await self._http.json(rq.rebase(_ref(sandbox), to, in_place, request_timeout_s))

    async def delete(
        self, sandbox: str | AsyncSandbox, *, force: bool = False, request_timeout_s: Timeout = UNSET
    ) -> Destroyed:
        """Destroys it with its disk; a persistent one only with ``force``."""
        return await self._http.json(rq.delete(_ref(sandbox), force, request_timeout_s))

    async def bulk_kill(
        self,
        labels: Mapping[str, str],
        *,
        states: Sequence[str] | None = None,
        dry_run: bool = False,
        force: bool = False,
        request_timeout_s: Timeout = UNSET,
    ) -> BulkKillResult:
        """Destroys every sandbox with all of ``labels``, disks included; persistent ones only with ``force``."""
        return await self._http.json(rq.bulk_kill(labels, states, dry_run, force, request_timeout_s))


class AsyncFiles:
    """``sb.files``: paths are relative to ``/workspace``, or absolute under it."""

    def __init__(self, sandbox: AsyncSandbox) -> None:
        self._id, self._http = sandbox.id, sandbox._http

    async def stat(self, path: str, *, follow_symlinks: bool = False, request_timeout_s: Timeout = UNSET) -> FileEntry:
        return await self._http.json(rq.file_stat(self._id, path, follow_symlinks, request_timeout_s))

    async def list(
        self,
        path: str = ".",
        *,
        recursive: bool = False,
        max_depth: int | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        request_timeout_s: Timeout = UNSET,
    ) -> FileList:
        """One page of a directory; ``cursor`` is the ``next_cursor`` of the page before."""
        return await self._http.json(rq.file_list(self._id, path, recursive, max_depth, limit, cursor, request_timeout_s))

    async def read(
        self, path: str, *, offset: int = 0, limit: int | None = None, request_timeout_s: Timeout = UNSET
    ) -> FileReadResult:
        """A file's bytes from ``offset`` on, at most 16 MiB (or ``limit``) at once."""
        resp = await self._http.open(rq.file_read(self._id, path, offset, limit, request_timeout_s))
        return rq.file_result(await resp.read(), {h: resp.header(h) for h in rq.FILE_HEADERS})

    async def write(
        self,
        path: str,
        data: bytes | str,
        *,
        mode: str | int | None = None,
        parents: bool = False,
        append: bool = False,
        exclusive: bool = False,
        request_timeout_s: Timeout = UNSET,
    ) -> FileEntry:
        """Replaces the file in one step, or adds to it with ``append``. ``mode`` is octal: ``"644"`` or ``0o644``."""
        return await self._http.json(rq.file_write(self._id, path, data, mode, parents, append, exclusive,
                                             request_timeout_s))

    async def mkdir(
        self,
        path: str,
        *,
        parents: bool = False,
        mode: str | int | None = None,
        request_timeout_s: Timeout = UNSET,
    ) -> FileEntry:
        return await self._http.json(rq.file_mkdir(self._id, path, parents, mode, request_timeout_s))

    async def move(
        self, src: str, dst: str, *, overwrite: bool = False, request_timeout_s: Timeout = UNSET
    ) -> FileEntry:
        return await self._http.json(rq.file_move(self._id, src, dst, overwrite, request_timeout_s))

    async def remove(
        self, path: str, *, recursive: bool = False, force: bool = False, request_timeout_s: Timeout = UNSET
    ) -> FileRemoved:
        return await self._http.json(rq.file_remove(self._id, path, recursive, force, request_timeout_s))

    def watch(
        self,
        path: str = ".",
        *,
        recursive: bool = False,
        max_depth: int | None = None,
        request_timeout_s: Timeout = UNSET,
    ) -> AsyncEventStream[FileWatchEvent]:
        """Changes in a directory as they happen, ``ready`` first. After an ``overflow`` list the directory again."""
        r = rq.file_watch(self._id, path, recursive, max_depth, request_timeout_s)
        return AsyncEventStream(self._http, r, rq.watch_events())


class AsyncProcesses:
    """``sb.processes``: processes that go on when the request that started them is over."""

    def __init__(self, sandbox: AsyncSandbox) -> None:
        self._id, self._http = sandbox.id, sandbox._http

    async def start(
        self,
        cmd: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        buffer_bytes: int | None = None,
        retain_s: int | None = None,
        stdin_open: bool = True,
        request_timeout_s: Timeout = UNSET,
    ) -> Process:
        return await self._http.json(rq.process_start(self._id, cmd, env, cwd, buffer_bytes, retain_s, stdin_open,
                                                request_timeout_s))

    async def list(self, *, include_exited: bool = True, request_timeout_s: Timeout = UNSET) -> ProcessList:
        return await self._http.json(rq.process_list(self._id, include_exited, request_timeout_s))

    async def get(self, proc_id: str, *, request_timeout_s: Timeout = UNSET) -> Process:
        return await self._http.json(rq.process_get(self._id, proc_id, request_timeout_s))

    def output(
        self, proc_id: str, *, cursor: int = 0, follow: bool = True, request_timeout_s: Timeout = UNSET
    ) -> AsyncEventStream[ProcessOutputEvent]:
        """The output from ``cursor`` on, until the process exits (or up to now with ``follow=False``). An ``output``
        event's bytes are in its ``data``; after a lost connection go on at the last ``next_offset``."""
        r = rq.process_output(self._id, proc_id, cursor, follow, request_timeout_s)
        return AsyncEventStream(self._http, r, rq.output_events())

    async def stdin(
        self,
        proc_id: str,
        *,
        data: bytes | None = None,
        text: str | None = None,
        eof: bool = False,
        request_timeout_s: Timeout = UNSET,
    ) -> ProcessStdinResult:
        """Writes ``data`` or ``text``, then closes stdin with ``eof``. ``written`` may be less than was given."""
        return await self._http.json(rq.process_stdin(self._id, proc_id, data, text, eof, request_timeout_s))

    async def signal(self, proc_id: str, signal: int, *, request_timeout_s: Timeout = UNSET) -> ProcessSignalResult:
        return await self._http.json(rq.process_signal(self._id, proc_id, signal, request_timeout_s))

    async def delete(self, proc_id: str, *, force: bool = False, request_timeout_s: Timeout = UNSET) -> ProcessDeleted:
        """Forgets a process and its output; ``force`` kills one that still runs."""
        return await self._http.json(rq.process_delete(self._id, proc_id, force, request_timeout_s))


class AsyncBases:
    """``client.bases``: the installed base images."""

    def __init__(self, client: AsyncHomeSandboxClient) -> None:
        self._http = client._http

    async def list(self, *, request_timeout_s: Timeout = UNSET) -> BaseList:
        return await self._http.json(rq.base_list(request_timeout_s))

    async def gc(self, *, request_timeout_s: Timeout = UNSET) -> BaseGcResult:
        """Removes the images nothing uses any more."""
        return await self._http.json(rq.base_gc(request_timeout_s))

    async def build(
        self,
        from_image: str,
        *,
        name: str | None = None,
        replace: bool = False,
        builder_base: str | None = None,
        platform: str | None = None,
        vcpu: int | None = None,
        mem_mib: int | None = None,
        disk_gib: int | None = None,
        timeout_s: int | None = None,
        registry_auth: Mapping[str, str] | None = None,
        request_timeout_s: Timeout = UNSET,
    ) -> BaseBuildResult:
        """Makes a base of an OCI image, which may take minutes. Without ``name`` it is called after the image, as
        ``hsbx`` does it: ``python:3.13`` becomes ``python-3.13``. ``registry_auth`` holds ``username`` and
        ``password``, or ``token``."""
        r = rq.base_build(from_image, name, replace, timeout_s, registry_auth, request_timeout_s,
                          builder_base=builder_base, platform=platform, vcpu=vcpu, mem_mib=mem_mib, disk_gib=disk_gib)
        return await self._http.json(r)


class AsyncWarmBases:
    """``client.warm_bases``: saved sandboxes that new ones can start from."""

    def __init__(self, client: AsyncHomeSandboxClient) -> None:
        self._http = client._http

    async def list(
        self, *, limit: int | None = None, cursor: str | None = None, request_timeout_s: Timeout = UNSET
    ) -> WarmBaseList:
        return await self._http.json(rq.warm_list(limit, cursor, request_timeout_s))

    async def save(
        self,
        sandbox: str | AsyncSandbox,
        name: str,
        *,
        replace: bool = False,
        allow_slow_freeze: bool = False,
        request_timeout_s: Timeout = UNSET,
    ) -> WarmSaveResult:
        return await self._http.json(rq.warm_save(_ref(sandbox), name, replace, allow_slow_freeze, request_timeout_s))

    async def delete(self, name: str, *, request_timeout_s: Timeout = UNSET) -> WarmDeleted:
        return await self._http.json(rq.warm_delete(name, request_timeout_s))


class AsyncTokens:
    """``client.tokens``: scoped, expiring API tokens. Only the root token may use it."""

    def __init__(self, client: AsyncHomeSandboxClient) -> None:
        self._http = client._http

    async def list(self, *, include_revoked: bool = False, request_timeout_s: Timeout = UNSET) -> TokenList:
        return await self._http.json(rq.token_list(include_revoked, request_timeout_s))

    async def create(
        self,
        name: str,
        scopes: Sequence[str],
        *,
        sandbox_id: str | None = None,
        label_selector: Mapping[str, str] | None = None,
        ttl_s: int | None = None,
        never_expires: bool = False,
        request_timeout_s: Timeout = UNSET,
    ) -> TokenCreated:
        """Mints a token. The answer's ``token`` is shown this once; it expires in 24 hours unless told otherwise."""
        return await self._http.json(rq.token_create(name, scopes, sandbox_id, label_selector, ttl_s, never_expires,
                                               request_timeout_s))

    async def revoke(self, token_id: str, *, request_timeout_s: Timeout = UNSET) -> TokenRevoked:
        return await self._http.json(rq.token_revoke(token_id, request_timeout_s))
