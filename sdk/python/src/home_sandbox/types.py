"""The types of requests and answers: the generated ones, and what the clients make of answers.

Answers are the daemon's JSON objects as they came (typed as ``TypedDict``): a newer daemon may add fields.
"""
from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
from typing import Any, Dict

from . import _generated as _g
from ._generated import (
    Base as Base,
    BaseBuildRequest as BaseBuildRequest,
    BaseBuildResult as BaseBuildResult,
    BaseGcResult as BaseGcResult,
    BaseList as BaseList,
    BaseSource as BaseSource,
    BulkKillFailed as BulkKillFailed,
    BulkKillRequest as BulkKillRequest,
    BulkKillResult as BulkKillResult,
    BulkKillSkipped as BulkKillSkipped,
    CreateRequest as CreateRequest,
    CreateResult as CreateResult,
    Destroyed as Destroyed,
    Endpoint as Endpoint,
    EndpointRevoked as EndpointRevoked,
    ErrorCode as ErrorCode,
    ExecFrame as ExecFrame,
    FileEntry as FileEntry,
    FileKind as FileKind,
    FileList as FileList,
    FileRemoved as FileRemoved,
    FileWatchEvent as FileWatchEvent,
    Health as Health,
    Inbound as Inbound,
    LabelSelector as LabelSelector,
    Labels as Labels,
    MkdirRequest as MkdirRequest,
    MoveRequest as MoveRequest,
    PatchRequest as PatchRequest,
    Process as Process,
    ProcessDeleted as ProcessDeleted,
    ProcessList as ProcessList,
    ProcessSignalResult as ProcessSignalResult,
    ProcessStartRequest as ProcessStartRequest,
    ProcessState as ProcessState,
    ProcessStdinRequest as ProcessStdinRequest,
    ProcessStdinResult as ProcessStdinResult,
    RebaseRequest as RebaseRequest,
    RebaseResult as RebaseResult,
    SandboxList as SandboxList,
    SandboxState as SandboxState,
    SandboxStateResult as SandboxStateResult,
    SignalResult as SignalResult,
    StoreEntry as StoreEntry,
    Token as Token,
    TokenCreateRequest as TokenCreateRequest,
    TokenCreated as TokenCreated,
    TokenId as TokenId,
    TokenList as TokenList,
    TokenRevoked as TokenRevoked,
    TokenScope as TokenScope,
    WarmBase as WarmBase,
    WarmBaseList as WarmBaseList,
    WarmDeleted as WarmDeleted,
    WarmSaveRequest as WarmSaveRequest,
    WarmSaveResult as WarmSaveResult,
)
from .errors import ProtocolError

# By assignment: a type checker takes `import X as Y` for private.
SandboxCount = _g.Count
SandboxInfo = _g.Sandbox
# The plain name is the class with `data`.
ProcessOutputEventDict = _g.ProcessOutputEvent

# ---- What answers become


@dataclass(frozen=True)
class ExecResult:
    """A finished command. ``exit_code`` is 128 + the signal when one ended it."""

    exit_code: int
    stdout: bytes = field(repr=False)
    stderr: bytes = field(repr=False)
    timed_out: bool = False
    # Only a daemon that names its one-shot execs sets it; `signal_exec` takes the id of a WebSocket exec.
    exec_id: str | None = None

    @property
    def stdout_text(self) -> str:
        return self.stdout.decode("utf-8", "replace")

    @property
    def stderr_text(self) -> str:
        return self.stderr.decode("utf-8", "replace")


@dataclass(frozen=True)
class FileReadResult:
    """Bytes of a file: ``data`` starts at ``offset`` of a file of ``size`` bytes, which goes on if ``truncated``."""

    data: bytes = field(repr=False)
    size: int
    offset: int
    truncated: bool
    mtime_ms: int

    @property
    def text(self) -> str:
        return self.data.decode("utf-8", "replace")


class _OutputEvent(Dict[str, Any]):
    @property
    def type(self) -> str:
        return str(self.get("type", ""))

    @property
    def data(self) -> bytes:
        """The output of this event, decoded; empty for an event without any."""
        try:
            return base64.b64decode(self.get("b64") or "", validate=True)
        except (binascii.Error, ValueError, TypeError):
            raise ProtocolError("an output event is not base64") from None


class ExecEvent(_OutputEvent):
    """One frame of an exec stream (an :class:`ExecFrame` object): ``stdout``, ``stderr``, ``timeout``, ``exit`` or
    ``error``."""


class ProcessOutputEvent(_OutputEvent):
    """One event of a process's output (a :class:`ProcessOutputEventDict` object): ``attached``, ``output``,
    ``truncated``, ``exit``, ``end`` or ``error``."""
