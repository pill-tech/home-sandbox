/**
 * The types of requests and answers: the generated ones, and what the client makes of answers.
 *
 * Answers are the daemon's JSON objects as they came, with the names of the wire: a newer daemon may add fields.
 */
import type * as g from "./generated.ts";

export type {
  Base,
  BaseBuildRequest,
  BaseBuildResult,
  BaseGcResult,
  BaseList,
  BaseSource,
  BulkKillFailed,
  BulkKillRequest,
  BulkKillResult,
  BulkKillSkipped,
  CreateRequest,
  CreateResult,
  Destroyed,
  Endpoint,
  EndpointRevoked,
  ErrorCode,
  ExecFrame,
  FileEntry,
  FileKind,
  FileList,
  FileRemoved,
  FileWatchEvent,
  Health,
  Inbound,
  LabelSelector,
  Labels,
  MkdirRequest,
  MoveRequest,
  PatchRequest,
  Process,
  ProcessDeleted,
  ProcessList,
  ProcessSignalResult,
  ProcessStartRequest,
  ProcessState,
  ProcessStdinRequest,
  ProcessStdinResult,
  RebaseRequest,
  RebaseResult,
  SandboxList,
  SandboxState,
  SandboxStateResult,
  SignalResult,
  StoreEntry,
  Token,
  TokenCreateRequest,
  TokenCreated,
  TokenId,
  TokenList,
  TokenRevoked,
  TokenScope,
  WarmBase,
  WarmBaseList,
  WarmDeleted,
  WarmSaveRequest,
  WarmSaveResult,
  Count as SandboxCount,
  Error as ErrorBody,
  ProcessOutputEvent as ProcessOutputFrame,
  Sandbox as SandboxInfo,
} from "./generated.ts";

// ---- What answers become

/** A finished command. `exitCode` is 128 + the signal when one ended it. */
export class ExecResult {
  readonly exitCode: number;
  readonly stdout: Uint8Array;
  readonly stderr: Uint8Array;
  readonly timedOut: boolean;
  /** Only a daemon that names its one-shot execs sets it; `signalExec` takes the id of a WebSocket exec. */
  readonly execId: string | null;

  constructor(exitCode: number, stdout: Uint8Array, stderr: Uint8Array, timedOut: boolean, execId: string | null) {
    this.exitCode = exitCode;
    this.stdout = stdout;
    this.stderr = stderr;
    this.timedOut = timedOut;
    this.execId = execId;
  }

  get stdoutText(): string {
    return new TextDecoder().decode(this.stdout);
  }

  get stderrText(): string {
    return new TextDecoder().decode(this.stderr);
  }
}

/** Bytes of a file: `data` starts at `offset` of a file of `size` bytes, which goes on if `truncated`. */
export class FileReadResult {
  readonly data: Uint8Array;
  readonly size: number;
  readonly offset: number;
  readonly truncated: boolean;
  readonly mtimeMs: number;

  constructor(data: Uint8Array, size: number, offset: number, truncated: boolean, mtimeMs: number) {
    this.data = data;
    this.size = size;
    this.offset = offset;
    this.truncated = truncated;
    this.mtimeMs = mtimeMs;
  }

  get text(): string {
    return new TextDecoder().decode(this.data);
  }
}

/** One frame of an exec stream; `data` is the output of a `stdout` or `stderr` one, decoded. */
export type ExecEvent = g.ExecFrame & { data?: Uint8Array };

/** One event of a process's output; `data` is the output of an `output` one, decoded. */
export type ProcessOutputEvent = g.ProcessOutputEvent & { data?: Uint8Array };
