/**
 * Client of home-sandboxd, the daemon that runs Firecracker microVM sandboxes on a host you own.
 *
 * ```ts
 * import { HomeSandboxClient } from "home-sandbox";
 * const client = new HomeSandboxClient(); // HSBX_URL, and HSBX_TOKEN or HSBX_TOKEN_FILE
 * const out = await client.withSandbox({ base: "dev" }, (sb) => sb.exec(["uname", "-a"]));
 * console.log(out.stdoutText);
 * ```
 */
export { deriveBaseName, HomeSandboxClient, Sandbox } from "./client.ts";
export type {
  Bases,
  BuildOptions,
  CreateOptions,
  ExecOptions,
  Files,
  FileWriteOptions,
  Processes,
  ProcessStartOptions,
  Sandboxes,
  SandboxOptions,
  Tokens,
  UpdateOptions,
  WaitOptions,
  WarmBases,
} from "./client.ts";
export {
  HomeSandboxError,
  ConnectionError,
  TimeoutError,
  ProtocolError,
  ApiError,
  BadRequestError,
  UnauthorizedError,
  ForbiddenError,
  NotFoundError,
  ConflictError,
  PayloadTooLargeError,
  RateLimitError,
  UnsupportedError,
  CapacityError,
} from "./errors.ts";
export { API_VERSION, OPENAPI_VERSION, OPERATIONS } from "./generated.ts";
export { parseNdjson, parseSse } from "./stream.ts";
export { VERSION } from "./transport.ts";
export type { ClientOptions, RequestOptions } from "./transport.ts";
export { ExecResult, FileReadResult } from "./types.ts";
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
  ErrorBody,
  ErrorCode,
  ExecEvent,
  ExecFrame,
  FileEntry,
  FileKind,
  FileList,
  FileRemoved,
  FileWatchEvent,
  Health,
  Inbound,
  Labels,
  LabelSelector,
  MkdirRequest,
  MoveRequest,
  PatchRequest,
  Process,
  ProcessDeleted,
  ProcessList,
  ProcessOutputEvent,
  ProcessOutputFrame,
  ProcessSignalResult,
  ProcessStartRequest,
  ProcessState,
  ProcessStdinRequest,
  ProcessStdinResult,
  RebaseRequest,
  RebaseResult,
  SandboxCount,
  SandboxInfo,
  SandboxList,
  SandboxState,
  SandboxStateResult,
  SignalResult,
  StoreEntry,
  Token,
  TokenCreated,
  TokenCreateRequest,
  TokenId,
  TokenList,
  TokenRevoked,
  TokenScope,
  WarmBase,
  WarmBaseList,
  WarmDeleted,
  WarmSaveRequest,
  WarmSaveResult,
} from "./types.ts";
