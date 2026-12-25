"""The blocking client: :class:`HomeSandboxClient` and :class:`Sandbox`.

Every method takes ``request_timeout_s``: how long one wait for the daemon may last, instead of the client's
``timeout_s`` (or of a longer default, for requests that do their work before they answer). None waits forever.
"""
from __future__ import annotations

import logging
import os
import ssl
import time
from typing import Any, Mapping, Sequence, Union

from . import _requests as rq
from ._transport import UNSET, Config, EventStream, Transport, Unset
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

Timeout = Union[float, None, Unset]
_POLL_S = 0.25
_log = logging.getLogger("home_sandbox")


class HomeSandboxClient:
    """A client of one home-sandboxd.

    ``base_url``: the argument, else ``HSBX_URL``, else ``http://127.0.0.1:7420``. The token: ``token``, else
    ``HSBX_TOKEN``, else ``token_file``, else the file ``HSBX_TOKEN_FILE`` names. It never appears in an error or a
    ``repr``. Every request has a connection of its own, so there is nothing to close and threads may share a client.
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
        self._http = Transport(self._cfg)
        self.sandboxes = Sandboxes(self)
        self.bases = Bases(self)
        self.warm_bases = WarmBases(self)
        self.tokens = Tokens(self)

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self._cfg!r})"

    @property
    def base_url(self) -> str:
        return self._cfg.base_url

    def health(self, *, request_timeout_s: Timeout = UNSET) -> Health:
        """The daemon's state; ``ok`` when it can admit a sandbox right now."""
        return self._http.json(rq.health(request_timeout_s))

    def metrics(self, *, request_timeout_s: Timeout = UNSET) -> str:
        """The host's metrics as OpenMetrics text."""
        return self._http.bytes(rq.metrics(request_timeout_s)).decode("utf-8", "replace")

    def attach(self, sandbox: str) -> Sandbox:
        """A handle on a sandbox that exists, by id or name. Asks the daemon nothing."""
        return Sandbox(self, sandbox)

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
    ) -> SandboxContext:
        """``with client.sandbox("dev") as sb:``: a new ephemeral sandbox, running inside the block and destroyed after
        it unless ``keep``. ``base`` is ``dev`` when neither it nor ``from_warm`` is given."""
        create = rq.create(base, from_warm, False, UNSET, vcpu=vcpu, mem_mib=mem_mib, disk_gib=disk_gib,
                           labels=None if labels is None else dict(labels), name=name, isolated=isolated, ttl_s=ttl_s,
                           inbound=inbound)
        return SandboxContext(self, create, keep, wait_timeout_s)


class SandboxContext:
    """What :meth:`HomeSandboxClient.sandbox` returns."""

    def __init__(self, client: HomeSandboxClient, create: Any, keep: bool, wait_timeout_s: float) -> None:
        self._client, self._create, self._keep, self._wait_timeout_s = client, create, keep, wait_timeout_s
        self._sandbox: Sandbox | None = None

    def __enter__(self) -> Sandbox:
        sb = Sandbox(self._client, rq.new_id(self._client._http.json(self._create)))
        try:
            sb.wait_running(timeout_s=self._wait_timeout_s)
        except BaseException:
            # Never handed out, so not kept either.
            self._destroy(sb, quiet=True)
            raise
        self._sandbox = sb
        return sb

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        sb, self._sandbox = self._sandbox, None
        if sb is not None and not self._keep:
            self._destroy(sb, quiet=exc_type is not None)

    def _destroy(self, sb: Sandbox, quiet: bool) -> None:
        """Gone already is fine. With `quiet`, a failure is logged: the exception on its way matters more."""
        try:
            sb.delete()
        except NotFoundError:
            pass
        except HomeSandboxError as e:
            if not quiet:
                raise
            _log.warning("sandbox %s was not destroyed: %s", sb.id, e)


class Sandbox:
    """A handle on one sandbox: ``id`` is what every request names it by (its id, or the name given to ``attach``)."""

    def __init__(self, client: HomeSandboxClient, sandbox: str) -> None:
        rq.sandbox_path(sandbox)
        self._client = client
        self._http = client._http
        self.id = sandbox
        self.files = Files(self)
        self.processes = Processes(self)

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.id!r})"

    # -- lifecycle

    def info(self, *, request_timeout_s: Timeout = UNSET) -> SandboxInfo:
        return self._client.sandboxes.get(self, request_timeout_s=request_timeout_s)

    def wait_running(self, *, timeout_s: float = 300.0) -> SandboxInfo:
        """Waits until a starting sandbox runs; raises when it stopped or failed instead, or after ``timeout_s``."""
        end = time.monotonic() + timeout_s
        while True:
            info = self.info()
            if rq.is_running(info):
                return info
            left = end - time.monotonic()
            if left <= 0:
                raise rq.not_running(self.id, timeout_s)
            time.sleep(min(_POLL_S, left))

    def update(
        self,
        *,
        persistent: bool | Unset = UNSET,
        labels: Mapping[str, str] | Unset = UNSET,
        ttl_s: int | None | Unset = UNSET,
        name: str | None | Unset = UNSET,
        request_timeout_s: Timeout = UNSET,
    ) -> SandboxInfo:
        return self._client.sandboxes.update(self, persistent=persistent, labels=labels, ttl_s=ttl_s, name=name,
                                             request_timeout_s=request_timeout_s)

    def stop(self, *, request_timeout_s: Timeout = UNSET) -> SandboxStateResult:
        return self._client.sandboxes.stop(self, request_timeout_s=request_timeout_s)

    def kill(self, *, request_timeout_s: Timeout = UNSET) -> SandboxStateResult:
        return self._client.sandboxes.kill(self, request_timeout_s=request_timeout_s)

    def resume(
        self, *, wait: bool = True, wait_timeout_s: float = 300.0, request_timeout_s: Timeout = UNSET
    ) -> SandboxInfo | SandboxStateResult:
        return self._client.sandboxes.resume(self, wait=wait, wait_timeout_s=wait_timeout_s,
                                             request_timeout_s=request_timeout_s)

    def rebase(self, *, to: str, in_place: bool = False, request_timeout_s: Timeout = UNSET) -> RebaseResult:
        return self._client.sandboxes.rebase(self, to=to, in_place=in_place, request_timeout_s=request_timeout_s)

    def delete(self, *, force: bool = False, request_timeout_s: Timeout = UNSET) -> Destroyed:
        return self._client.sandboxes.delete(self, force=force, request_timeout_s=request_timeout_s)

    # -- exec

    def exec(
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
        with self.exec_stream(cmd, env=env, cwd=cwd, timeout_s=timeout_s, stdin=stdin,
                              request_timeout_s=request_timeout_s) as events:
            for e in events:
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
    ) -> EventStream[ExecEvent]:
        """A command's events as they come, the last one ``exit`` or ``error``. Closing the stream early kills the
        command."""
        r = rq.exec_stream(self.id, cmd, env, cwd, timeout_s, stdin, request_timeout_s)
        return EventStream(self._http.open(r), rq.exec_events())

    def signal_exec(self, exec_id: str, signal: int, *, request_timeout_s: Timeout = UNSET) -> SignalResult:
        """Signals a running WebSocket exec, the only kind with an ``exec_id``."""
        return self._http.json(rq.signal_exec(self.id, exec_id, signal, request_timeout_s))

    # -- archives and endpoints

    def sync(self, *, path: str | None = None, request_timeout_s: Timeout = UNSET) -> bytes:
        """The running sandbox's workspace (or ``path`` in the guest) as a tar archive."""
        resp = self._http.open(rq.archive(self.id, "sync", path, request_timeout_s))
        return rq.check_sync(resp.read(), resp.header("X-Sync-Bytes"))

    def export(self, *, path: str | None = None, request_timeout_s: Timeout = UNSET) -> bytes:
        """The workspace of a running or stopped sandbox (or ``path`` in it) as a zstd-compressed tar archive."""
        return self._http.bytes(rq.archive(self.id, "export", path, request_timeout_s))

    def open_endpoint(self, port: int, *, public: bool = False, request_timeout_s: Timeout = UNSET) -> Endpoint:
        """An HTTPS URL for a port of the sandbox. A private one holds its key: treat the URL as a secret."""
        return self._http.json(rq.open_endpoint(self.id, port, public, request_timeout_s))

    def revoke_endpoint(
        self, port: int, *, public: bool = False, request_timeout_s: Timeout = UNSET
    ) -> EndpointRevoked:
        """Closes the private (or the public) endpoint of a port; ``was_open`` tells whether there was one."""
        return self._http.json(rq.revoke_endpoint(self.id, port, public, request_timeout_s))


def _ref(sandbox: str | Sandbox) -> str:
    return sandbox.id if isinstance(sandbox, Sandbox) else sandbox


class Sandboxes:
    """``client.sandboxes``. ``sandbox`` is an id, a name or a :class:`Sandbox`."""

    def __init__(self, client: HomeSandboxClient) -> None:
        self._client, self._http = client, client._http

    def create(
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
    ) -> Sandbox:
        """Creates a sandbox on ``base`` (``dev`` by default) or from the warm base ``from_warm``, and waits until it
        runs unless ``wait`` is false. When that wait fails the sandbox is not destroyed."""
        r = rq.create(base, from_warm, persistent, request_timeout_s, vcpu=vcpu, mem_mib=mem_mib, disk_gib=disk_gib,
                      labels=None if labels is None else dict(labels), name=name, isolated=isolated,
                      isolate_scrub_extra=None if isolate_scrub_extra is None else list(isolate_scrub_extra),
                      isolate_preserve=None if isolate_preserve is None else list(isolate_preserve), ttl_s=ttl_s,
                      inbound=inbound, thread=thread, project=project)
        sb = Sandbox(self._client, rq.new_id(self._http.json(r)))
        if wait:
            sb.wait_running(timeout_s=wait_timeout_s)
        return sb

    def get(self, sandbox: str | Sandbox, *, request_timeout_s: Timeout = UNSET) -> SandboxInfo:
        return self._http.json(rq.get(_ref(sandbox), request_timeout_s))

    def list(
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
        return self._http.json(rq.list_sandboxes(state, persistent, base, name, labels, limit, cursor,
                                                 request_timeout_s))

    def count(self, *, request_timeout_s: Timeout = UNSET) -> SandboxCount:
        return self._http.json(rq.count(request_timeout_s))

    def update(
        self,
        sandbox: str | Sandbox,
        *,
        persistent: bool | Unset = UNSET,
        labels: Mapping[str, str] | Unset = UNSET,
        ttl_s: int | None | Unset = UNSET,
        name: str | None | Unset = UNSET,
        request_timeout_s: Timeout = UNSET,
    ) -> SandboxInfo:
        """Changes what is given; None clears ``ttl_s`` or ``name``."""
        return self._http.json(rq.update(_ref(sandbox), request_timeout_s, persistent=persistent,
                                         labels=labels if isinstance(labels, Unset) else dict(labels), ttl_s=ttl_s,
                                         name=name))

    def stop(self, sandbox: str | Sandbox, *, request_timeout_s: Timeout = UNSET) -> SandboxStateResult:
        """Stops it gracefully; its disk stays for ``resume``."""
        return self._http.json(rq.verb(_ref(sandbox), "stop", request_timeout_s))

    def kill(self, sandbox: str | Sandbox, *, request_timeout_s: Timeout = UNSET) -> SandboxStateResult:
        """Cuts its power; its disk stays for ``resume``."""
        return self._http.json(rq.verb(_ref(sandbox), "kill", request_timeout_s))

    def resume(
        self,
        sandbox: str | Sandbox,
        *,
        wait: bool = True,
        wait_timeout_s: float = 300.0,
        request_timeout_s: Timeout = UNSET,
    ) -> SandboxInfo | SandboxStateResult:
        """Boots a stopped sandbox again. Returns the running sandbox, or with ``wait=False`` its id and state."""
        started: SandboxStateResult = self._http.json(rq.verb(_ref(sandbox), "resume", request_timeout_s))
        if not wait:
            return started
        return Sandbox(self._client, rq.new_id(started)).wait_running(timeout_s=wait_timeout_s)

    def rebase(
        self, sandbox: str | Sandbox, *, to: str, in_place: bool = False, request_timeout_s: Timeout = UNSET
    ) -> RebaseResult:
        """Moves a stopped persistent sandbox onto the base ``to``: its workspace, or with ``in_place`` its disk."""
        return self._http.json(rq.rebase(_ref(sandbox), to, in_place, request_timeout_s))

    def delete(
        self, sandbox: str | Sandbox, *, force: bool = False, request_timeout_s: Timeout = UNSET
    ) -> Destroyed:
        """Destroys it with its disk; a persistent one only with ``force``."""
        return self._http.json(rq.delete(_ref(sandbox), force, request_timeout_s))

    def bulk_kill(
        self,
        labels: Mapping[str, str],
        *,
        states: Sequence[str] | None = None,
        dry_run: bool = False,
        force: bool = False,
        request_timeout_s: Timeout = UNSET,
    ) -> BulkKillResult:
        """Destroys every sandbox with all of ``labels``, disks included; persistent ones only with ``force``."""
        return self._http.json(rq.bulk_kill(labels, states, dry_run, force, request_timeout_s))


class Files:
    """``sb.files``: paths are relative to ``/workspace``, or absolute under it."""

    def __init__(self, sandbox: Sandbox) -> None:
        self._id, self._http = sandbox.id, sandbox._http

    def stat(self, path: str, *, follow_symlinks: bool = False, request_timeout_s: Timeout = UNSET) -> FileEntry:
        return self._http.json(rq.file_stat(self._id, path, follow_symlinks, request_timeout_s))

    def list(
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
        return self._http.json(rq.file_list(self._id, path, recursive, max_depth, limit, cursor, request_timeout_s))

    def read(
        self, path: str, *, offset: int = 0, limit: int | None = None, request_timeout_s: Timeout = UNSET
    ) -> FileReadResult:
        """A file's bytes from ``offset`` on, at most 16 MiB (or ``limit``) at once."""
        resp = self._http.open(rq.file_read(self._id, path, offset, limit, request_timeout_s))
        return rq.file_result(resp.read(), {h: resp.header(h) for h in rq.FILE_HEADERS})

    def write(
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
        return self._http.json(rq.file_write(self._id, path, data, mode, parents, append, exclusive,
                                             request_timeout_s))

    def mkdir(
        self,
        path: str,
        *,
        parents: bool = False,
        mode: str | int | None = None,
        request_timeout_s: Timeout = UNSET,
    ) -> FileEntry:
        return self._http.json(rq.file_mkdir(self._id, path, parents, mode, request_timeout_s))

    def move(
        self, src: str, dst: str, *, overwrite: bool = False, request_timeout_s: Timeout = UNSET
    ) -> FileEntry:
        return self._http.json(rq.file_move(self._id, src, dst, overwrite, request_timeout_s))

    def remove(
        self, path: str, *, recursive: bool = False, force: bool = False, request_timeout_s: Timeout = UNSET
    ) -> FileRemoved:
        return self._http.json(rq.file_remove(self._id, path, recursive, force, request_timeout_s))

    def watch(
        self,
        path: str = ".",
        *,
        recursive: bool = False,
        max_depth: int | None = None,
        request_timeout_s: Timeout = UNSET,
    ) -> EventStream[FileWatchEvent]:
        """Changes in a directory as they happen, ``ready`` first. After an ``overflow`` list the directory again."""
        r = rq.file_watch(self._id, path, recursive, max_depth, request_timeout_s)
        return EventStream(self._http.open(r), rq.watch_events())


class Processes:
    """``sb.processes``: processes that go on when the request that started them is over."""

    def __init__(self, sandbox: Sandbox) -> None:
        self._id, self._http = sandbox.id, sandbox._http

    def start(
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
        return self._http.json(rq.process_start(self._id, cmd, env, cwd, buffer_bytes, retain_s, stdin_open,
                                                request_timeout_s))

    def list(self, *, include_exited: bool = True, request_timeout_s: Timeout = UNSET) -> ProcessList:
        return self._http.json(rq.process_list(self._id, include_exited, request_timeout_s))

    def get(self, proc_id: str, *, request_timeout_s: Timeout = UNSET) -> Process:
        return self._http.json(rq.process_get(self._id, proc_id, request_timeout_s))

    def output(
        self, proc_id: str, *, cursor: int = 0, follow: bool = True, request_timeout_s: Timeout = UNSET
    ) -> EventStream[ProcessOutputEvent]:
        """The output from ``cursor`` on, until the process exits (or up to now with ``follow=False``). An ``output``
        event's bytes are in its ``data``; after a lost connection go on at the last ``next_offset``."""
        r = rq.process_output(self._id, proc_id, cursor, follow, request_timeout_s)
        return EventStream(self._http.open(r), rq.output_events())

    def stdin(
        self,
        proc_id: str,
        *,
        data: bytes | None = None,
        text: str | None = None,
        eof: bool = False,
        request_timeout_s: Timeout = UNSET,
    ) -> ProcessStdinResult:
        """Writes ``data`` or ``text``, then closes stdin with ``eof``. ``written`` may be less than was given."""
        return self._http.json(rq.process_stdin(self._id, proc_id, data, text, eof, request_timeout_s))

    def signal(self, proc_id: str, signal: int, *, request_timeout_s: Timeout = UNSET) -> ProcessSignalResult:
        return self._http.json(rq.process_signal(self._id, proc_id, signal, request_timeout_s))

    def delete(self, proc_id: str, *, force: bool = False, request_timeout_s: Timeout = UNSET) -> ProcessDeleted:
        """Forgets a process and its output; ``force`` kills one that still runs."""
        return self._http.json(rq.process_delete(self._id, proc_id, force, request_timeout_s))


class Bases:
    """``client.bases``: the installed base images."""

    def __init__(self, client: HomeSandboxClient) -> None:
        self._http = client._http

    def list(self, *, request_timeout_s: Timeout = UNSET) -> BaseList:
        return self._http.json(rq.base_list(request_timeout_s))

    def gc(self, *, request_timeout_s: Timeout = UNSET) -> BaseGcResult:
        """Removes the images nothing uses any more."""
        return self._http.json(rq.base_gc(request_timeout_s))

    def build(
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
        return self._http.json(r)


class WarmBases:
    """``client.warm_bases``: saved sandboxes that new ones can start from."""

    def __init__(self, client: HomeSandboxClient) -> None:
        self._http = client._http

    def list(
        self, *, limit: int | None = None, cursor: str | None = None, request_timeout_s: Timeout = UNSET
    ) -> WarmBaseList:
        return self._http.json(rq.warm_list(limit, cursor, request_timeout_s))

    def save(
        self,
        sandbox: str | Sandbox,
        name: str,
        *,
        replace: bool = False,
        allow_slow_freeze: bool = False,
        request_timeout_s: Timeout = UNSET,
    ) -> WarmSaveResult:
        return self._http.json(rq.warm_save(_ref(sandbox), name, replace, allow_slow_freeze, request_timeout_s))

    def delete(self, name: str, *, request_timeout_s: Timeout = UNSET) -> WarmDeleted:
        return self._http.json(rq.warm_delete(name, request_timeout_s))


class Tokens:
    """``client.tokens``: scoped, expiring API tokens. Only the root token may use it."""

    def __init__(self, client: HomeSandboxClient) -> None:
        self._http = client._http

    def list(self, *, include_revoked: bool = False, request_timeout_s: Timeout = UNSET) -> TokenList:
        return self._http.json(rq.token_list(include_revoked, request_timeout_s))

    def create(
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
        return self._http.json(rq.token_create(name, scopes, sandbox_id, label_selector, ttl_s, never_expires,
                                               request_timeout_s))

    def revoke(self, token_id: str, *, request_timeout_s: Timeout = UNSET) -> TokenRevoked:
        return self._http.json(rq.token_revoke(token_id, request_timeout_s))
