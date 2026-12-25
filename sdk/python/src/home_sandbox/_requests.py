"""Every operation of the API as a :class:`Request`, and what its answer becomes. No I/O: both clients use these."""
from __future__ import annotations

import base64
import re
from typing import Any, Iterable, Mapping, Sequence

from . import errors
from ._transport import EventDecoder, NdjsonDecoder, Request, SseDecoder, Unset, event_error, json_body, segment
from .types import ExecEvent, ExecResult, FileReadResult, ProcessOutputEvent

# For requests that do their work before they answer (a stop, a copy, a rebase): seconds, unless the caller says.
LONG_S = 1800.0
# What the daemon allows a command, and at most a base build, when the request does not say.
EXEC_DEFAULT_S = 3600.0
BUILD_MAX_S = 3600.0
# Beyond a command's or build's own limit, for its end to arrive.
MARGIN_S = 120.0
# The daemon sends a comment every few seconds on an idle event stream: this much silence means it is gone.
SILENCE_S = 120.0

EXEC_LAST = frozenset({"exit", "error"})
OUTPUT_LAST = frozenset({"exit", "end", "error"})
WATCH_LAST = frozenset({"root_removed", "error"})


def _or(given: float | None | Unset, default: float) -> float | None | Unset:
    return default if isinstance(given, Unset) else given


def _given(**fields: Any) -> dict[str, Any]:
    """The fields that are not None: a request holds only what the caller said, so older daemons take it too."""
    return {k: v for k, v in fields.items() if v is not None}


def _query(*pairs: tuple[str, Any]) -> list[tuple[str, str]]:
    out = []
    for k, v in pairs:
        if v is not None:
            out.append((k, ("true" if v else "false") if isinstance(v, bool) else str(v)))
    return out


def _true(v: bool) -> bool | None:
    """A flag that is false unless given: left out when false."""
    return True if v else None


def _json(method: str, path: str, body: Mapping[str, Any], wait: float | None | Unset) -> Request:
    return Request(method, path, body=json_body(body), timeout_s=wait)


def _words(cmd: Sequence[str]) -> list[str]:
    if isinstance(cmd, (str, bytes)):
        raise TypeError('cmd is a list of words; for a shell: ["sh", "-c", "..."]')
    return list(cmd)


def _bytes(data: bytes | str) -> bytes:
    return data.encode("utf-8") if isinstance(data, str) else bytes(data)


def _b64(data: bytes | str) -> str:
    return base64.b64encode(_bytes(data)).decode("ascii")


def _mode(mode: str | int | None) -> str | None:
    """Permission bits as the API takes them, octal digits: `0o644` is `"644"`."""
    return format(mode, "o") if isinstance(mode, int) else mode


def sandbox_path(sandbox: str, *rest: str) -> str:
    return "/".join(("/v1/sandboxes/" + segment(sandbox, "sandbox"), *rest))


# ---- Host


def health(wait: float | None | Unset) -> Request:
    return Request("GET", "/v1/health", timeout_s=wait)


def metrics(wait: float | None | Unset) -> Request:
    return Request("GET", "/metrics", accept="application/openmetrics-text", timeout_s=wait)


# ---- Sandboxes


def create(
    base: str | None,
    from_warm: str | None,
    persistent: bool,
    wait: float | None | Unset,
    **fields: Any,
) -> Request:
    if from_warm is not None and base is not None:
        raise ValueError("base and from_warm exclude each other")
    body = {"image": from_warm if from_warm is not None else base if base is not None else "dev"}
    body.update(_given(warm_only=_true(from_warm is not None), persistent=_true(persistent), **fields))
    return _json("POST", "/v1/sandboxes", body, _or(wait, LONG_S))


def get(sandbox: str, wait: float | None | Unset) -> Request:
    return Request("GET", sandbox_path(sandbox), timeout_s=wait)


def list_sandboxes(
    state: str | None,
    persistent: bool | None,
    base: str | None,
    name: str | None,
    labels: Mapping[str, str] | None,
    limit: int | None,
    cursor: str | None,
    wait: float | None | Unset,
) -> Request:
    query = _query(("state", state), ("persistent", persistent), ("base", base), ("name", name))
    query += [("label", f"{k}={v}") for k, v in (labels or {}).items()]
    return Request("GET", "/v1/sandboxes", query + _query(("limit", limit), ("cursor", cursor)), timeout_s=wait)


def count(wait: float | None | Unset) -> Request:
    return Request("GET", "/v1/sandboxes/count", timeout_s=wait)


def update(sandbox: str, wait: float | None | Unset, **fields: Any) -> Request:
    body = {k: v for k, v in fields.items() if not isinstance(v, Unset)}
    return _json("PATCH", sandbox_path(sandbox), body, _or(wait, LONG_S))


def verb(sandbox: str, what: str, wait: float | None | Unset) -> Request:
    return Request("POST", sandbox_path(sandbox, what), timeout_s=_or(wait, LONG_S))


def rebase(sandbox: str, to: str, in_place: bool, wait: float | None | Unset) -> Request:
    body = {"target_base": to, "mode": "in_place" if in_place else "workspace_only"}
    return _json("POST", sandbox_path(sandbox, "rebase"), body, _or(wait, LONG_S))


def delete(sandbox: str, force: bool, wait: float | None | Unset) -> Request:
    return Request("DELETE", sandbox_path(sandbox), _query(("force", _true(force))), timeout_s=_or(wait, LONG_S))


def bulk_kill(
    labels: Mapping[str, str],
    states: Sequence[str] | None,
    dry_run: bool,
    force: bool,
    wait: float | None | Unset,
) -> Request:
    if not labels:
        raise ValueError("bulk_kill needs at least one label")
    body = {"labels": dict(labels)}
    body.update(_given(states=None if states is None else list(states), dry_run=_true(dry_run), force=_true(force)))
    return _json("POST", "/v1/sandboxes/bulk-kill", body, _or(wait, LONG_S))


def new_id(answer: Mapping[str, Any]) -> str:
    v = answer.get("id")
    if not isinstance(v, str) or not v:
        raise errors.ProtocolError("the answer names no sandbox")
    return v


def is_running(info: Mapping[str, Any]) -> bool:
    """Whether a sandbox that is starting is there yet; raises when it never will be."""
    state = info.get("state")
    if state == "running":
        return True
    if state == "starting":
        return False
    why = f": {info['error']}" if info.get("error") else ""
    raise errors.HomeSandboxError(f"sandbox {info.get('id')} is {state}, not running{why}")


def not_running(sandbox: str, wait_timeout_s: float) -> errors.TimeoutError:
    return errors.TimeoutError(f"sandbox {sandbox} is not running after {wait_timeout_s} s")


# ---- Exec


def exec_stream(
    sandbox: str,
    cmd: Sequence[str],
    env: Mapping[str, str] | None,
    cwd: str | None,
    timeout_s: int | None,
    stdin: bytes | str | None,
    wait: float | None | Unset,
) -> Request:
    body: dict[str, Any] = {"cmd": _words(cmd)}
    body.update(_given(env=dict(env) if env else None, cwd=cwd, timeout_s=timeout_s,
                       stdin_b64=None if stdin is None else _b64(stdin)))
    # The command may be silent throughout: one read may take as long as the whole of it.
    r = _json("POST", sandbox_path(sandbox, "exec"), body, _or(wait, (timeout_s or EXEC_DEFAULT_S) + MARGIN_S))
    r.accept = "application/x-ndjson"
    return r


def exec_events() -> EventDecoder[ExecEvent]:
    return EventDecoder(NdjsonDecoder(), EXEC_LAST, ExecEvent)


class ExecCollector:
    """Exec events into an :class:`ExecResult`."""

    def __init__(self) -> None:
        self._out, self._err = bytearray(), bytearray()
        self._exec_id: str | None = None
        self.result: ExecResult | None = None

    def add(self, e: ExecEvent) -> None:
        if e.type == "stdout":
            self._out += e.data
        elif e.type == "stderr":
            self._err += e.data
        elif e.type == "error":
            raise event_error(e)
        elif e.type == "exit":
            code = e.get("code")
            if not isinstance(code, int):
                raise errors.ProtocolError("the exec ended without an exit code")
            self.result = ExecResult(code, bytes(self._out), bytes(self._err), e.get("timed_out") is True,
                                     self._exec_id)
        elif isinstance(e.get("exec_id"), str):
            self._exec_id = e["exec_id"]


def signal_exec(sandbox: str, exec_id: str, signal: int, wait: float | None | Unset) -> Request:
    return _json("POST", sandbox_path(sandbox, "exec", segment(exec_id, "exec_id"), "signal"), {"signal": signal}, wait)


# ---- Archives and endpoints


def archive(sandbox: str, what: str, path: str | None, wait: float | None | Unset) -> Request:
    r = _json("POST", sandbox_path(sandbox, what), _given(path=path), _or(wait, LONG_S))
    r.accept = {"sync": "application/x-tar", "export": "application/zstd"}[what]
    return r


def check_sync(data: bytes, said: str | None) -> bytes:
    if said is not None and said.strip() != str(len(data)):
        raise errors.ProtocolError(f"the archive has {len(data)} bytes, not the {said.strip()} the daemon said")
    return data


def open_endpoint(sandbox: str, port: int, public: bool, wait: float | None | Unset) -> Request:
    return _json("POST", sandbox_path(sandbox, "endpoints"), {"port": port, "public": public}, wait)


def revoke_endpoint(sandbox: str, port: int, public: bool, wait: float | None | Unset) -> Request:
    path = sandbox_path(sandbox, "endpoints", segment(port, "port"))
    return Request("DELETE", path, _query(("public", _true(public))), timeout_s=_or(wait, LONG_S))


# ---- Files


def _files(method: str, sandbox: str, what: str, query: list[tuple[str, str]], wait: float | None | Unset) -> Request:
    return Request(method, sandbox_path(sandbox, "files", *([what] if what else [])), query, timeout_s=wait)


def file_stat(sandbox: str, path: str, follow_symlinks: bool, wait: float | None | Unset) -> Request:
    return _files("GET", sandbox, "stat", _query(("path", path), ("follow_symlinks", _true(follow_symlinks))), wait)


def file_list(
    sandbox: str,
    path: str,
    recursive: bool,
    max_depth: int | None,
    limit: int | None,
    cursor: str | None,
    wait: float | None | Unset,
) -> Request:
    return _files("GET", sandbox, "list", _query(("path", path), ("recursive", _true(recursive)),
                                                 ("max_depth", max_depth), ("limit", limit), ("cursor", cursor)), wait)


def file_read(sandbox: str, path: str, offset: int, limit: int | None, wait: float | None | Unset) -> Request:
    r = _files("GET", sandbox, "content", _query(("path", path), ("offset", offset or None), ("limit", limit)), wait)
    r.accept = "application/octet-stream"
    return r


def file_result(data: bytes, header: Mapping[str, str | None]) -> FileReadResult:
    def number(name: str) -> int:
        v = (header.get(name) or "").strip()
        if not re.fullmatch(r"-?[0-9]{1,18}", v):
            raise errors.ProtocolError(f"the answer has no usable {name}")
        return int(v)

    return FileReadResult(data, number("X-File-Size"), number("X-File-Offset"),
                          (header.get("X-File-Truncated") or "").strip().lower() == "true", number("X-File-Mtime-Ms"))


FILE_HEADERS = ("X-File-Size", "X-File-Offset", "X-File-Truncated", "X-File-Mtime-Ms")


def file_write(
    sandbox: str,
    path: str,
    data: bytes | str,
    mode: str | int | None,
    parents: bool,
    append: bool,
    exclusive: bool,
    wait: float | None | Unset,
) -> Request:
    r = _files("PUT", sandbox, "content", _query(("path", path), ("mode", _mode(mode)), ("parents", _true(parents)),
                                                 ("append", _true(append)), ("exclusive", _true(exclusive))),
               _or(wait, MARGIN_S))
    r.body, r.content_type = _bytes(data), "application/octet-stream"
    return r


def file_mkdir(sandbox: str, path: str, parents: bool, mode: str | int | None, wait: float | None | Unset) -> Request:
    body = {"path": path, "parents": parents, **_given(mode=_mode(mode))}
    return _json("POST", sandbox_path(sandbox, "files", "mkdir"), body, wait)


def file_move(sandbox: str, src: str, dst: str, overwrite: bool, wait: float | None | Unset) -> Request:
    body = {"from": src, "to": dst, "overwrite": overwrite}
    return _json("POST", sandbox_path(sandbox, "files", "move"), body, wait)


def file_remove(sandbox: str, path: str, recursive: bool, force: bool, wait: float | None | Unset) -> Request:
    return _files("DELETE", sandbox, "", _query(("path", path), ("recursive", _true(recursive)),
                                                ("force", _true(force))), wait)


def file_watch(sandbox: str, path: str, recursive: bool, max_depth: int | None, wait: float | None | Unset) -> Request:
    r = _files("GET", sandbox, "watch", _query(("path", path), ("recursive", _true(recursive)),
                                               ("max_depth", max_depth)), _or(wait, SILENCE_S))
    r.accept = "text/event-stream"
    return r


def watch_events() -> EventDecoder[Any]:
    return EventDecoder(SseDecoder(), WATCH_LAST, lambda v: v)


# ---- Detached processes


def process_path(sandbox: str, proc_id: str, *rest: str) -> str:
    return sandbox_path(sandbox, "processes", segment(proc_id, "proc_id"), *rest)


def process_start(
    sandbox: str,
    cmd: Sequence[str],
    env: Mapping[str, str] | None,
    cwd: str | None,
    buffer_bytes: int | None,
    retain_s: int | None,
    stdin_open: bool,
    wait: float | None | Unset,
) -> Request:
    body: dict[str, Any] = {"cmd": _words(cmd)}
    body.update(_given(env=dict(env) if env else None, cwd=cwd, buffer_bytes=buffer_bytes, retain_s=retain_s))
    body["stdin_open"] = stdin_open
    return _json("POST", sandbox_path(sandbox, "processes"), body, wait)


def process_list(sandbox: str, include_exited: bool, wait: float | None | Unset) -> Request:
    query = [] if include_exited else _query(("include_exited", False))
    return Request("GET", sandbox_path(sandbox, "processes"), query, timeout_s=wait)


def process_get(sandbox: str, proc_id: str, wait: float | None | Unset) -> Request:
    return Request("GET", process_path(sandbox, proc_id), timeout_s=wait)


def process_output(sandbox: str, proc_id: str, cursor: int, follow: bool, wait: float | None | Unset) -> Request:
    query = _query(("cursor", cursor or None), ("follow", None if follow else False))
    return Request("GET", process_path(sandbox, proc_id, "output"), query, accept="text/event-stream",
                   timeout_s=_or(wait, SILENCE_S))


def output_events() -> EventDecoder[ProcessOutputEvent]:
    return EventDecoder(SseDecoder(), OUTPUT_LAST, ProcessOutputEvent)


def process_stdin(
    sandbox: str,
    proc_id: str,
    data: bytes | None,
    text: str | None,
    eof: bool,
    wait: float | None | Unset,
) -> Request:
    if data is not None and text is not None:
        raise ValueError("data and text exclude each other")
    body = _given(b64=None if data is None else _b64(data), text=text)
    body["eof"] = eof
    return _json("POST", process_path(sandbox, proc_id, "stdin"), body, wait)


def process_signal(sandbox: str, proc_id: str, signal: int, wait: float | None | Unset) -> Request:
    return _json("POST", process_path(sandbox, proc_id, "signal"), {"signal": signal}, wait)


def process_delete(sandbox: str, proc_id: str, force: bool, wait: float | None | Unset) -> Request:
    return Request("DELETE", process_path(sandbox, proc_id), _query(("force", _true(force))), timeout_s=wait)


# ---- Bases, warm bases, tokens


def derive_base_name(image: str) -> str:
    """The name `hsbx bases build` gives a base: `python:3.13` is `python-3.13`,
    `gcr.io/distroless/static-debian12:nonroot` is `distroless-static-debian12-nonroot`."""
    ref = image.split("@", 1)[0]
    host, slash, path = ref.partition("/")
    if not (slash and ("." in host or ":" in host or host == "localhost")):
        host, path = "", ref
    if host in ("", "docker.io", "index.docker.io", "registry-1.docker.io") and path.startswith("library/"):
        path = path[len("library/"):]
    name = re.sub(r"[^a-z0-9._-]", "", re.sub(r"[/:]", "-", _ascii_lower(path))).lstrip("._-")[:64].rstrip("._-")
    if not name:
        raise ValueError(f"no base name can be made from {image!r}: pass name")
    return name


def _ascii_lower(s: str) -> str:
    return "".join(c.lower() if c.isascii() else c for c in s)


def base_list(wait: float | None | Unset) -> Request:
    return Request("GET", "/v1/bases", timeout_s=wait)


def base_gc(wait: float | None | Unset) -> Request:
    return Request("DELETE", "/v1/bases/gc", timeout_s=_or(wait, LONG_S))


def base_build(
    from_image: str,
    name: str | None,
    replace: bool,
    timeout_s: int | None,
    registry_auth: Mapping[str, str] | None,
    wait: float | None | Unset,
    **fields: Any,
) -> Request:
    body: dict[str, Any] = {"name": name if name is not None else derive_base_name(from_image),
                            "from_image": from_image}
    body.update(_given(replace=_true(replace), timeout_s=timeout_s, **fields,
                       registry_auth=None if registry_auth is None else dict(registry_auth)))
    return _json("POST", "/v1/bases/build", body, _or(wait, (timeout_s or BUILD_MAX_S) + MARGIN_S))


def warm_list(limit: int | None, cursor: str | None, wait: float | None | Unset) -> Request:
    return Request("GET", "/v1/warm-bases", _query(("limit", limit), ("cursor", cursor)), timeout_s=wait)


def warm_save(sandbox: str, name: str, replace: bool, allow_slow_freeze: bool, wait: float | None | Unset) -> Request:
    body: dict[str, Any] = {"name": name, "sandbox_id": sandbox}
    body.update(_given(replace=_true(replace), allow_slow_freeze=_true(allow_slow_freeze)))
    return _json("POST", "/v1/warm-bases", body, _or(wait, LONG_S))


def warm_delete(name: str, wait: float | None | Unset) -> Request:
    return Request("DELETE", "/v1/warm-bases/" + segment(name, "name"), timeout_s=_or(wait, LONG_S))


def token_list(include_revoked: bool, wait: float | None | Unset) -> Request:
    return Request("GET", "/v1/tokens", _query(("include_revoked", _true(include_revoked))), timeout_s=wait)


def token_create(
    name: str,
    scopes: Iterable[str],
    sandbox_id: str | None,
    label_selector: Mapping[str, str] | None,
    ttl_s: int | None,
    never_expires: bool,
    wait: float | None | Unset,
) -> Request:
    if isinstance(scopes, str):
        raise TypeError("scopes is a list")
    if never_expires and ttl_s is not None:
        raise ValueError("ttl_s and never_expires exclude each other")
    body: dict[str, Any] = {"name": name, "scopes": list(scopes)}
    body.update(_given(sandbox_id=sandbox_id, label_selector=None if label_selector is None else dict(label_selector),
                       ttl_s=ttl_s, never_expires=_true(never_expires)))
    return _json("POST", "/v1/tokens", body, wait)


def token_revoke(token_id: str, wait: float | None | Unset) -> Request:
    return Request("DELETE", "/v1/tokens/" + segment(token_id, "token_id"), timeout_s=wait)
