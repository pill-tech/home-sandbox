/** {@link HomeSandboxClient} and {@link Sandbox}. */
import { apiError, ConnectionError, HomeSandboxError, NotFoundError, ProtocolError, TimeoutError } from "./errors.ts";
import { parseNdjson, parseSse } from "./stream.ts";
import type { JsonObject } from "./stream.ts";
import { segment, Transport } from "./transport.ts";
import type { ClientOptions, Request, RequestOptions } from "./transport.ts";
import { ExecResult, FileReadResult } from "./types.ts";
import type {
  BaseBuildRequest,
  BaseBuildResult,
  BaseGcResult,
  BaseList,
  BulkKillResult,
  CreateResult,
  Destroyed,
  Endpoint,
  EndpointRevoked,
  ExecEvent,
  FileEntry,
  FileList,
  FileRemoved,
  FileWatchEvent,
  Health,
  Inbound,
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
  SandboxState,
  SandboxStateResult,
  SignalResult,
  TokenCreated,
  TokenList,
  TokenRevoked,
  TokenScope,
  WarmBaseList,
  WarmDeleted,
  WarmSaveResult,
} from "./types.ts";

/** For requests that do their work before they answer (a stop, a copy, a rebase). */
const LONG_MS = 1_800_000;
/** What the daemon allows a command, and at most a base build, when the request does not say. */
const EXEC_DEFAULT_S = 3600;
const BUILD_MAX_S = 3600;
/** Beyond a command's or build's own limit, for its end to arrive. */
const MARGIN_MS = 120_000;
/** The daemon sends a comment every few seconds on an idle event stream: this much silence means it is gone. */
const SILENCE_MS = 120_000;
const POLL_MS = 250;
const RUNNING_MS = 300_000;

const EXEC_LAST = ["exit", "error"];
const OUTPUT_LAST = ["exit", "end", "error"];
const WATCH_LAST = ["root_removed", "error"];

export interface WaitOptions extends RequestOptions {
  /** Wait until the sandbox runs. Default true. */
  wait?: boolean;
  /** How long at most. Default 300000. */
  waitTimeoutMs?: number;
}

/** A new sandbox. Without `base` and `fromWarm` its base is `dev`. */
export interface SandboxOptions extends RequestOptions {
  base?: string;
  /** A warm base to start from, instead of `base`. */
  fromWarm?: string;
  vcpu?: number;
  memMib?: number;
  diskGib?: number;
  labels?: Record<string, string>;
  name?: string;
  isolated?: boolean;
  ttlS?: number;
  inbound?: Inbound;
  waitTimeoutMs?: number;
}

export interface CreateOptions extends SandboxOptions, WaitOptions {
  persistent?: boolean;
  isolateScrubExtra?: readonly string[];
  isolatePreserve?: readonly string[];
  /** Free-form tags. */
  thread?: string;
  project?: string;
}

export interface UpdateOptions extends RequestOptions {
  persistent?: boolean;
  labels?: Record<string, string>;
  /** null clears it. */
  ttlS?: number | null;
  /** null clears it. */
  name?: string | null;
}

export interface ExecOptions extends RequestOptions {
  env?: Record<string, string>;
  cwd?: string;
  /** The command's own limit in seconds: it is killed then and `timedOut` is set. The daemon's default is an hour. */
  timeoutS?: number;
  stdin?: Uint8Array | string;
}

export interface FileWriteOptions extends RequestOptions {
  /** Permission bits: `"644"` or `0o644`. */
  mode?: string | number;
  parents?: boolean;
  append?: boolean;
  exclusive?: boolean;
}

export interface ProcessStartOptions extends RequestOptions {
  env?: Record<string, string>;
  cwd?: string;
  bufferBytes?: number;
  retainS?: number;
  /** Default true. */
  stdinOpen?: boolean;
}

export interface BuildOptions extends RequestOptions {
  /** Default: after the image, as `hsbx` does it (`python:3.13` becomes `python-3.13`). */
  name?: string;
  replace?: boolean;
  builderBase?: string;
  platform?: BaseBuildRequest["platform"];
  vcpu?: number;
  memMib?: number;
  diskGib?: number;
  /** The build's own limit in seconds. */
  timeoutS?: number;
  registryAuth?: BaseBuildRequest["registry_auth"];
}

type Query = [string, string | number | boolean | undefined][];

/** The pairs that are given; a flag that is false by default is passed as `on(flag)`. */
function query(pairs: Query): [string, string][] {
  return pairs.filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)]);
}

const on = (flag: boolean | undefined): true | undefined => (flag ? true : undefined);

function sandboxPath(sandbox: string | Sandbox, ...rest: string[]): string {
  const id = typeof sandbox === "string" ? sandbox : sandbox.id;
  return ["/v1/sandboxes", segment(id, "sandbox"), ...rest].join("/");
}

function words(cmd: readonly string[]): string[] {
  if (!Array.isArray(cmd)) throw new TypeError('cmd is a list of words; for a shell: ["sh", "-c", "..."]');
  return [...(cmd as readonly string[])];
}

const utf8 = (data: Uint8Array | string): Uint8Array =>
  typeof data === "string" ? new TextEncoder().encode(data) : data;

function toBase64(data: Uint8Array | string): string {
  const bytes = utf8(data);
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

function fromBase64(s: string): Uint8Array {
  try {
    return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  } catch {
    throw new ProtocolError("an output event is not base64");
  }
}

/** Permission bits as the API takes them, octal digits: `0o644` is `"644"`. */
const octal = (mode: string | number | undefined): string | undefined =>
  typeof mode === "number" ? mode.toString(8) : mode;

function newId(answer: { id?: unknown }): string {
  if (typeof answer.id !== "string" || !answer.id) throw new ProtocolError("the answer names no sandbox");
  return answer.id;
}

function createRequest(o: CreateOptions): Request {
  if (o.base !== undefined && o.fromWarm !== undefined) {
    throw new TypeError("base and fromWarm exclude each other");
  }
  // A request holds only what the caller said (JSON leaves undefined out), so older daemons take it too.
  const json = {
    image: o.fromWarm ?? o.base ?? "dev",
    warm_only: on(o.fromWarm !== undefined),
    name: o.name,
    persistent: on(o.persistent),
    vcpu: o.vcpu,
    mem_mib: o.memMib,
    disk_gib: o.diskGib,
    labels: o.labels,
    isolated: o.isolated,
    isolate_scrub_extra: o.isolateScrubExtra,
    isolate_preserve: o.isolatePreserve,
    ttl_s: o.ttlS,
    inbound: o.inbound,
    thread: o.thread,
    project: o.project,
  };
  return { method: "POST", path: "/v1/sandboxes", json, options: o, defaultTimeoutMs: LONG_MS };
}

/** The name `hsbx bases build` gives a base: `gcr.io/distroless/cc:nonroot` is `distroless-cc-nonroot`. */
export function deriveBaseName(image: string): string {
  const ref = image.split("@", 1)[0] ?? "";
  const slash = ref.indexOf("/");
  let host = slash < 0 ? "" : ref.slice(0, slash);
  if (!/[.:]/.test(host) && host !== "localhost") host = "";
  let path = host ? ref.slice(slash + 1) : ref;
  if (["", "docker.io", "index.docker.io", "registry-1.docker.io"].includes(host)) path = path.replace(/^library\//, "");
  const name = path
    .replace(/[A-Z]/g, (c) => c.toLowerCase())
    .replace(/[/:]/g, "-")
    .replace(/[^a-z0-9._-]/g, "")
    .replace(/^[._-]+/, "")
    .slice(0, 64)
    .replace(/[._-]+$/, "");
  if (!name) throw new TypeError(`no base name can be made from ${JSON.stringify(image)}: pass name`);
  return name;
}

/** The events of a stream up to its last one: every stream of the API says how it ends. */
async function* events<T extends { type: string }>(http: Transport, r: Request, last: string[]): AsyncGenerator<T> {
  const chunks = (await http.open(r)).chunks();
  const parsed = r.accept === "text/event-stream" ? parseSse(chunks) : parseNdjson(chunks);
  for await (const e of parsed) {
    const b64 = e["b64"];
    yield (typeof b64 === "string" ? { ...e, data: fromBase64(b64) } : e) as unknown as T;
    if (last.includes(String(e["type"]))) return;
  }
  throw new ConnectionError("the stream ended before its last event");
}

function join(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** Waits, unless the signal is or gets aborted. */
function pause(ms: number, signal: AbortSignal | undefined): Promise<void> {
  return new Promise((resolve, reject) => {
    signal?.throwIfAborted();
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/**
 * A client of one home-sandboxd.
 *
 * The token comes from `token`, else the environment's `HSBX_TOKEN`, else `tokenFile`, else the file `HSBX_TOKEN_FILE`
 * names. It never appears in an error, in `JSON.stringify` or in what `console.log` shows.
 */
export class HomeSandboxClient {
  readonly #http: Transport;
  readonly sandboxes: Sandboxes;
  readonly bases: Bases;
  readonly warmBases: WarmBases;
  readonly tokens: Tokens;

  constructor(options: ClientOptions = {}) {
    this.#http = new Transport(options);
    this.sandboxes = new Sandboxes(this, this.#http);
    this.bases = new Bases(this.#http);
    this.warmBases = new WarmBases(this.#http);
    this.tokens = new Tokens(this.#http);
  }

  get baseUrl(): string {
    return this.#http.baseUrl;
  }

  toJSON(): object {
    return { baseUrl: this.baseUrl };
  }

  /** The daemon's state; `ok` when it can admit a sandbox right now. */
  health(options?: RequestOptions): Promise<Health> {
    return this.#http.json({ method: "GET", path: "/v1/health", options });
  }

  /** The host's metrics as OpenMetrics text. */
  metrics(options?: RequestOptions): Promise<string> {
    return this.#http.text({ method: "GET", path: "/metrics", accept: "application/openmetrics-text", options });
  }

  /** A handle on a sandbox that exists, by id or name. Asks the daemon nothing. */
  attach(sandbox: string): Sandbox {
    return new Sandbox(this, this.#http, sandbox);
  }

  /**
   * Runs `body` with a new ephemeral sandbox, and destroys it afterwards unless `keep`. Returns what `body` returns; an
   * error of `body` is thrown even when the sandbox could then not be destroyed.
   */
  async withSandbox<T>(
    options: SandboxOptions & { keep?: boolean },
    body: (sandbox: Sandbox) => T | Promise<T>,
  ): Promise<T> {
    const { signal, timeoutMs, waitTimeoutMs, keep, ...rest } = options;
    const sandbox = await this.sandboxes.create({ ...rest, signal, timeoutMs, wait: false });
    let ready = false;
    let result: T;
    try {
      await sandbox.waitRunning({ signal, timeoutMs: waitTimeoutMs });
      ready = true;
      result = await body(sandbox);
    } catch (e) {
      // One that never ran was never handed out, so it is not kept either.
      if (!ready || !keep) await sandbox[Symbol.asyncDispose]().catch(() => {});
      throw e;
    }
    if (!keep) await sandbox[Symbol.asyncDispose]();
    return result;
  }
}

/** A handle on one sandbox. `id` is what every request names it by: its id, or the name given to `attach`. */
export class Sandbox {
  readonly id: string;
  readonly files: Files;
  readonly processes: Processes;
  readonly #client: HomeSandboxClient;
  readonly #http: Transport;

  constructor(client: HomeSandboxClient, http: Transport, id: string) {
    segment(id, "sandbox");
    this.id = id;
    this.#client = client;
    this.#http = http;
    this.files = new Files(http, id);
    this.processes = new Processes(http, id);
  }

  toJSON(): object {
    return { id: this.id };
  }

  /**
   * Destroys the sandbox at the end of an `await using` block, one gone already included. A persistent one is refused
   * (`ConflictError`): `delete({ force: true })` it.
   */
  async [Symbol.asyncDispose](): Promise<void> {
    try {
      await this.delete();
    } catch (e) {
      if (!(e instanceof NotFoundError)) throw e;
    }
  }

  info(options?: RequestOptions): Promise<SandboxInfo> {
    return this.#client.sandboxes.get(this, options);
  }

  /** Waits until a starting sandbox runs; throws when it stopped or failed instead, or after `timeoutMs` (300000). */
  async waitRunning(options: { timeoutMs?: number; signal?: AbortSignal } = {}): Promise<SandboxInfo> {
    const ms = options.timeoutMs ?? RUNNING_MS;
    const end = Date.now() + ms;
    for (;;) {
      const info = await this.info({ signal: options.signal });
      if (info.state === "running") return info;
      if (info.state !== "starting") {
        throw new HomeSandboxError(
          `sandbox ${info.id} is ${info.state}, not running${info.error ? `: ${info.error}` : ""}`,
        );
      }
      const left = end - Date.now();
      if (left <= 0) throw new TimeoutError(`sandbox ${this.id} is not running after ${ms} ms`);
      await pause(Math.min(POLL_MS, left), options.signal);
    }
  }

  update(options: UpdateOptions): Promise<SandboxInfo> {
    return this.#client.sandboxes.update(this, options);
  }

  stop(options?: RequestOptions): Promise<SandboxStateResult> {
    return this.#client.sandboxes.stop(this, options);
  }

  kill(options?: RequestOptions): Promise<SandboxStateResult> {
    return this.#client.sandboxes.kill(this, options);
  }

  resume(options?: WaitOptions): Promise<SandboxInfo | SandboxStateResult> {
    return this.#client.sandboxes.resume(this, options);
  }

  rebase(options: { to: string; inPlace?: boolean } & RequestOptions): Promise<RebaseResult> {
    return this.#client.sandboxes.rebase(this, options);
  }

  delete(options?: { force?: boolean } & RequestOptions): Promise<Destroyed> {
    return this.#client.sandboxes.delete(this, options);
  }

  /**
   * Runs a command to its end and returns all of its output. A non-zero exit code is a result, not an error; an
   * {@link ApiError} says that the command could not be run or its sandbox went away.
   */
  async exec(cmd: readonly string[], options: ExecOptions = {}): Promise<ExecResult> {
    const out: Uint8Array[] = [];
    const err: Uint8Array[] = [];
    let execId: string | null = null;
    for await (const e of this.execStream(cmd, options)) {
      const id = (e as { exec_id?: unknown }).exec_id;
      if (typeof id === "string") execId = id;
      if (e.type === "stdout") out.push(e.data ?? new Uint8Array());
      else if (e.type === "stderr") err.push(e.data ?? new Uint8Array());
      else if (e.type === "error") {
        const { type: _type, code, message, ...extra } = e;
        throw apiError(0, String(code ?? "stream_failed"), message ?? "", extra);
      } else if (e.type === "exit") {
        if (typeof e.code !== "number") throw new ProtocolError("the exec ended without an exit code");
        return new ExecResult(e.code, join(out), join(err), e.timed_out === true, execId);
      }
    }
    throw new ConnectionError("the stream ended before its last event");
  }

  /** A command's events as they come, the last one `exit` or `error`. Leaving the loop early kills the command. */
  execStream(cmd: readonly string[], options: ExecOptions = {}): AsyncGenerator<ExecEvent> {
    const { env, cwd, timeoutS, stdin } = options;
    const json = {
      cmd: words(cmd),
      env: env && Object.keys(env).length > 0 ? env : undefined,
      cwd,
      timeout_s: timeoutS,
      stdin_b64: stdin === undefined ? undefined : toBase64(stdin),
    };
    // The command may be silent throughout: one wait may take as long as the whole of it.
    const defaultTimeoutMs = (timeoutS ?? EXEC_DEFAULT_S) * 1000 + MARGIN_MS;
    const path = sandboxPath(this.id, "exec");
    return events(
      this.#http,
      { method: "POST", path, json, accept: "application/x-ndjson", options, defaultTimeoutMs },
      EXEC_LAST,
    );
  }

  /** Signals a running WebSocket exec, the only kind with an id. */
  signalExec(execId: string, signal: number, options?: RequestOptions): Promise<SignalResult> {
    const path = sandboxPath(this.id, "exec", segment(execId, "execId"), "signal");
    return this.#http.json({ method: "POST", path, json: { signal }, options });
  }

  /** The running sandbox's workspace (or `path` in the guest) as a tar archive. */
  async sync(options: { path?: string } & RequestOptions = {}): Promise<Uint8Array> {
    const answer = await this.#http.open(this.#archive("sync", "application/x-tar", options));
    const data = await answer.bytes();
    const said = answer.headers.get("x-sync-bytes")?.trim();
    if (said !== undefined && said !== String(data.length)) {
      throw new ProtocolError(`the archive has ${data.length} bytes, not the ${said} the daemon said`);
    }
    return data;
  }

  /** The workspace of a running or stopped sandbox (or `path` in it) as a zstd-compressed tar archive. */
  export(options: { path?: string } & RequestOptions = {}): Promise<Uint8Array> {
    return this.#http.bytes(this.#archive("export", "application/zstd", options));
  }

  #archive(what: string, accept: string, options: { path?: string } & RequestOptions): Request {
    const json = { path: options.path };
    return { method: "POST", path: sandboxPath(this.id, what), json, accept, options, defaultTimeoutMs: LONG_MS };
  }

  /** An HTTPS URL for a port of the sandbox. A private one holds its key: treat the URL as a secret. */
  openEndpoint(port: number, options: { public?: boolean } & RequestOptions = {}): Promise<Endpoint> {
    const json = { port, public: options.public ?? false };
    return this.#http.json({ method: "POST", path: sandboxPath(this.id, "endpoints"), json, options });
  }

  /** Closes the private (or the public) endpoint of a port; `was_open` tells whether there was one. */
  revokeEndpoint(port: number, options: { public?: boolean } & RequestOptions = {}): Promise<EndpointRevoked> {
    const path = sandboxPath(this.id, "endpoints", segment(port, "port"));
    const q = query([["public", on(options.public)]]);
    return this.#http.json({ method: "DELETE", path, query: q, options, defaultTimeoutMs: LONG_MS });
  }
}

/** `client.sandboxes`. `sandbox` is an id, a name or a {@link Sandbox}. */
export class Sandboxes {
  readonly #client: HomeSandboxClient;
  readonly #http: Transport;

  constructor(client: HomeSandboxClient, http: Transport) {
    this.#client = client;
    this.#http = http;
  }

  /**
   * Creates a sandbox, and waits until it runs unless `wait` is false. When that wait fails the sandbox is not
   * destroyed.
   */
  async create(options: CreateOptions = {}): Promise<Sandbox> {
    const made = await this.#http.json<CreateResult>(createRequest(options));
    const sandbox = new Sandbox(this.#client, this.#http, newId(made));
    if (options.wait ?? true) {
      await sandbox.waitRunning({ signal: options.signal, timeoutMs: options.waitTimeoutMs });
    }
    return sandbox;
  }

  get(sandbox: string | Sandbox, options?: RequestOptions): Promise<SandboxInfo> {
    return this.#send("GET", sandboxPath(sandbox), options);
  }

  /** One page of sandboxes; `cursor` is the `next` of the page before. */
  list(
    options: {
      state?: SandboxState;
      persistent?: boolean;
      base?: string;
      name?: string;
      labels?: Record<string, string>;
      limit?: number;
      cursor?: string;
    } & RequestOptions = {},
  ): Promise<SandboxList> {
    const { state, persistent, base, name, labels, limit, cursor } = options;
    const q = query([
      ["state", state],
      ["persistent", persistent],
      ["base", base],
      ["name", name],
      ...Object.entries(labels ?? {}).map(([k, v]): [string, string] => ["label", `${k}=${v}`]),
      ["limit", limit],
      ["cursor", cursor],
    ]);
    return this.#http.json({ method: "GET", path: "/v1/sandboxes", query: q, options });
  }

  count(options?: RequestOptions): Promise<SandboxCount> {
    return this.#send("GET", "/v1/sandboxes/count", options);
  }

  /** Changes what is given; null clears `ttlS` or `name`. */
  update(sandbox: string | Sandbox, options: UpdateOptions): Promise<SandboxInfo> {
    const { persistent, labels, ttlS, name } = options;
    return this.#send("PATCH", sandboxPath(sandbox), options, { persistent, labels, ttl_s: ttlS, name }, LONG_MS);
  }

  /** Stops it gracefully; its disk stays for `resume`. */
  stop(sandbox: string | Sandbox, options?: RequestOptions): Promise<SandboxStateResult> {
    return this.#send("POST", sandboxPath(sandbox, "stop"), options, undefined, LONG_MS);
  }

  /** Cuts its power; its disk stays for `resume`. */
  kill(sandbox: string | Sandbox, options?: RequestOptions): Promise<SandboxStateResult> {
    return this.#send("POST", sandboxPath(sandbox, "kill"), options, undefined, LONG_MS);
  }

  /** Boots a stopped sandbox again. Returns the running sandbox, or with `wait: false` its id and state. */
  async resume(sandbox: string | Sandbox, options: WaitOptions = {}): Promise<SandboxInfo | SandboxStateResult> {
    const path = sandboxPath(sandbox, "resume");
    const started = await this.#send<SandboxStateResult>("POST", path, options, undefined, LONG_MS);
    if (options.wait === false) return started;
    return new Sandbox(this.#client, this.#http, newId(started)).waitRunning({
      signal: options.signal,
      timeoutMs: options.waitTimeoutMs,
    });
  }

  /** Moves a stopped persistent sandbox onto the base `to`: its workspace, or with `inPlace` its whole disk. */
  rebase(
    sandbox: string | Sandbox,
    options: { to: string; inPlace?: boolean } & RequestOptions,
  ): Promise<RebaseResult> {
    const json = { target_base: options.to, mode: options.inPlace ? "in_place" : "workspace_only" };
    return this.#send("POST", sandboxPath(sandbox, "rebase"), options, json, LONG_MS);
  }

  /** Destroys it with its disk; a persistent one only with `force`. */
  delete(sandbox: string | Sandbox, options: { force?: boolean } & RequestOptions = {}): Promise<Destroyed> {
    const q = query([["force", on(options.force)]]);
    const path = sandboxPath(sandbox);
    return this.#http.json({ method: "DELETE", path, query: q, options, defaultTimeoutMs: LONG_MS });
  }

  /** Destroys every sandbox with all of `labels`, disks included; persistent ones only with `force`. */
  bulkKill(
    labels: Record<string, string>,
    options: { states?: readonly SandboxState[]; dryRun?: boolean; force?: boolean } & RequestOptions = {},
  ): Promise<BulkKillResult> {
    if (Object.keys(labels).length === 0) throw new TypeError("bulkKill needs at least one label");
    const json = { labels, states: options.states, dry_run: on(options.dryRun), force: on(options.force) };
    return this.#send("POST", "/v1/sandboxes/bulk-kill", options, json, LONG_MS);
  }

  #send<T>(
    method: string,
    path: string,
    options: RequestOptions | undefined,
    json?: JsonObject,
    defaultTimeoutMs?: number,
  ): Promise<T> {
    return this.#http.json<T>({ method, path, options, json, defaultTimeoutMs });
  }
}

/** `sb.files`: paths are relative to `/workspace`, or absolute under it. */
export class Files {
  readonly #http: Transport;
  readonly #id: string;

  constructor(http: Transport, id: string) {
    this.#http = http;
    this.#id = id;
  }

  stat(path: string, options: { followSymlinks?: boolean } & RequestOptions = {}): Promise<FileEntry> {
    const q: Query = [["path", path], ["follow_symlinks", on(options.followSymlinks)]];
    return this.#http.json(this.#request("GET", "stat", q, options));
  }

  /** One page of a directory; `cursor` is the `next_cursor` of the page before. */
  list(
    path = ".",
    options: { recursive?: boolean; maxDepth?: number; limit?: number; cursor?: string } & RequestOptions = {},
  ): Promise<FileList> {
    const { recursive, maxDepth, limit, cursor } = options;
    const q: Query = [["path", path], ["recursive", on(recursive)], ["max_depth", maxDepth], ["limit", limit], ["cursor", cursor]];
    return this.#http.json(this.#request("GET", "list", q, options));
  }

  /** A file's bytes from `offset` on, at most 16 MiB (or `limit`) at once. */
  async read(path: string, options: { offset?: number; limit?: number } & RequestOptions = {}): Promise<FileReadResult> {
    const q: Query = [["path", path], ["offset", options.offset || undefined], ["limit", options.limit]];
    const answer = await this.#http.open({
      ...this.#request("GET", "content", q, options),
      accept: "application/octet-stream",
    });
    const number = (name: string): number => {
      const v = answer.headers.get(name)?.trim() ?? "";
      if (!/^-?[0-9]{1,15}$/.test(v)) throw new ProtocolError(`the answer has no usable ${name}`);
      return Number(v);
    };
    const data = await answer.bytes();
    const truncated = answer.headers.get("X-File-Truncated")?.trim().toLowerCase() === "true";
    return new FileReadResult(data, number("X-File-Size"), number("X-File-Offset"), truncated, number("X-File-Mtime-Ms"));
  }

  /** Replaces the file in one step, or adds to it with `append`. */
  write(path: string, data: Uint8Array | string, options: FileWriteOptions = {}): Promise<FileEntry> {
    const { mode, parents, append, exclusive } = options;
    const q: Query = [
      ["path", path],
      ["mode", octal(mode)],
      ["parents", on(parents)],
      ["append", on(append)],
      ["exclusive", on(exclusive)],
    ];
    const r = this.#request("PUT", "content", q, options);
    return this.#http.json({ ...r, bytes: utf8(data), defaultTimeoutMs: MARGIN_MS });
  }

  mkdir(path: string, options: { parents?: boolean; mode?: string | number } & RequestOptions = {}): Promise<FileEntry> {
    const json = { path, parents: options.parents ?? false, mode: octal(options.mode) };
    return this.#http.json({ ...this.#request("POST", "mkdir", [], options), json });
  }

  move(from: string, to: string, options: { overwrite?: boolean } & RequestOptions = {}): Promise<FileEntry> {
    const json = { from, to, overwrite: options.overwrite ?? false };
    return this.#http.json({ ...this.#request("POST", "move", [], options), json });
  }

  remove(path: string, options: { recursive?: boolean; force?: boolean } & RequestOptions = {}): Promise<FileRemoved> {
    const q: Query = [["path", path], ["recursive", on(options.recursive)], ["force", on(options.force)]];
    return this.#http.json(this.#request("DELETE", "", q, options));
  }

  /** Changes in a directory as they happen, `ready` first. After an `overflow` list the directory again. */
  watch(
    path = ".",
    options: { recursive?: boolean; maxDepth?: number } & RequestOptions = {},
  ): AsyncGenerator<FileWatchEvent> {
    const q: Query = [["path", path], ["recursive", on(options.recursive)], ["max_depth", options.maxDepth]];
    const r = this.#request("GET", "watch", q, options);
    return events(this.#http, { ...r, accept: "text/event-stream", defaultTimeoutMs: SILENCE_MS }, WATCH_LAST);
  }

  #request(method: string, what: string, q: Query, options: RequestOptions): Request {
    return { method, path: sandboxPath(this.#id, "files", ...(what ? [what] : [])), query: query(q), options };
  }
}

/** `sb.processes`: processes that go on when the request that started them is over. */
export class Processes {
  readonly #http: Transport;
  readonly #id: string;

  constructor(http: Transport, id: string) {
    this.#http = http;
    this.#id = id;
  }

  start(cmd: readonly string[], options: ProcessStartOptions = {}): Promise<Process> {
    const { env, cwd, bufferBytes, retainS, stdinOpen } = options;
    const json = {
      cmd: words(cmd),
      env: env && Object.keys(env).length > 0 ? env : undefined,
      cwd,
      buffer_bytes: bufferBytes,
      retain_s: retainS,
      stdin_open: stdinOpen ?? true,
    };
    return this.#http.json({ method: "POST", path: sandboxPath(this.#id, "processes"), json, options });
  }

  list(options: { includeExited?: boolean } & RequestOptions = {}): Promise<ProcessList> {
    const q = query([["include_exited", options.includeExited === false ? false : undefined]]);
    return this.#http.json({ method: "GET", path: sandboxPath(this.#id, "processes"), query: q, options });
  }

  get(procId: string, options?: RequestOptions): Promise<Process> {
    return this.#http.json({ method: "GET", path: this.#path(procId), options });
  }

  /**
   * The output from `cursor` on, until the process exits (or up to now with `follow: false`). An `output` event's bytes
   * are in its `data`; after a lost connection go on at the last `next_offset`.
   */
  output(
    procId: string,
    options: { cursor?: number; follow?: boolean } & RequestOptions = {},
  ): AsyncGenerator<ProcessOutputEvent> {
    const q = query([
      ["cursor", options.cursor || undefined],
      ["follow", options.follow === false ? false : undefined],
    ]);
    const path = this.#path(procId, "output");
    return events(
      this.#http,
      { method: "GET", path, query: q, accept: "text/event-stream", options, defaultTimeoutMs: SILENCE_MS },
      OUTPUT_LAST,
    );
  }

  /** Writes `data` or `text`, then closes stdin with `eof`. `written` may be less than was given. */
  stdin(
    procId: string,
    options: { data?: Uint8Array; text?: string; eof?: boolean } & RequestOptions,
  ): Promise<ProcessStdinResult> {
    const { data, text, eof } = options;
    if (data !== undefined && text !== undefined) throw new TypeError("data and text exclude each other");
    const json = { b64: data === undefined ? undefined : toBase64(data), text, eof: eof ?? false };
    return this.#http.json({ method: "POST", path: this.#path(procId, "stdin"), json, options });
  }

  signal(procId: string, signal: number, options?: RequestOptions): Promise<ProcessSignalResult> {
    return this.#http.json({ method: "POST", path: this.#path(procId, "signal"), json: { signal }, options });
  }

  /** Forgets a process and its output; `force` kills one that still runs. */
  delete(procId: string, options: { force?: boolean } & RequestOptions = {}): Promise<ProcessDeleted> {
    const q = query([["force", on(options.force)]]);
    return this.#http.json({ method: "DELETE", path: this.#path(procId), query: q, options });
  }

  #path(procId: string, ...rest: string[]): string {
    return sandboxPath(this.#id, "processes", segment(procId, "procId"), ...rest);
  }
}

/** `client.bases`: the installed base images. */
export class Bases {
  readonly #http: Transport;

  constructor(http: Transport) {
    this.#http = http;
  }

  list(options?: RequestOptions): Promise<BaseList> {
    return this.#http.json({ method: "GET", path: "/v1/bases", options });
  }

  /** Removes the images nothing uses any more. */
  gc(options?: RequestOptions): Promise<BaseGcResult> {
    return this.#http.json({ method: "DELETE", path: "/v1/bases/gc", options, defaultTimeoutMs: LONG_MS });
  }

  /** Makes a base of an OCI image, which may take minutes. */
  build(fromImage: string, options: BuildOptions = {}): Promise<BaseBuildResult> {
    const json = {
      name: options.name ?? deriveBaseName(fromImage),
      from_image: fromImage,
      replace: on(options.replace),
      builder_base: options.builderBase,
      platform: options.platform,
      vcpu: options.vcpu,
      mem_mib: options.memMib,
      disk_gib: options.diskGib,
      timeout_s: options.timeoutS,
      registry_auth: options.registryAuth,
    };
    const defaultTimeoutMs = (options.timeoutS ?? BUILD_MAX_S) * 1000 + MARGIN_MS;
    return this.#http.json({ method: "POST", path: "/v1/bases/build", json, options, defaultTimeoutMs });
  }
}

/** `client.warmBases`: saved sandboxes that new ones can start from. */
export class WarmBases {
  readonly #http: Transport;

  constructor(http: Transport) {
    this.#http = http;
  }

  list(options: { limit?: number; cursor?: string } & RequestOptions = {}): Promise<WarmBaseList> {
    const q = query([["limit", options.limit], ["cursor", options.cursor]]);
    return this.#http.json({ method: "GET", path: "/v1/warm-bases", query: q, options });
  }

  save(
    sandbox: string | Sandbox,
    name: string,
    options: { replace?: boolean; allowSlowFreeze?: boolean } & RequestOptions = {},
  ): Promise<WarmSaveResult> {
    const json = {
      name,
      sandbox_id: typeof sandbox === "string" ? sandbox : sandbox.id,
      replace: on(options.replace),
      allow_slow_freeze: on(options.allowSlowFreeze),
    };
    return this.#http.json({ method: "POST", path: "/v1/warm-bases", json, options, defaultTimeoutMs: LONG_MS });
  }

  delete(name: string, options?: RequestOptions): Promise<WarmDeleted> {
    const path = `/v1/warm-bases/${segment(name, "name")}`;
    return this.#http.json({ method: "DELETE", path, options, defaultTimeoutMs: LONG_MS });
  }
}

/** `client.tokens`: scoped, expiring API tokens. Only the root token may use it. */
export class Tokens {
  readonly #http: Transport;

  constructor(http: Transport) {
    this.#http = http;
  }

  list(options: { includeRevoked?: boolean } & RequestOptions = {}): Promise<TokenList> {
    const q = query([["include_revoked", on(options.includeRevoked)]]);
    return this.#http.json({ method: "GET", path: "/v1/tokens", query: q, options });
  }

  /** Mints a token. The answer's `token` is shown this once; it expires in 24 hours unless told otherwise. */
  create(
    name: string,
    scopes: readonly TokenScope[],
    options: {
      sandboxId?: string;
      labelSelector?: Record<string, string>;
      ttlS?: number;
      neverExpires?: boolean;
    } & RequestOptions = {},
  ): Promise<TokenCreated> {
    if (options.neverExpires && options.ttlS !== undefined) {
      throw new TypeError("ttlS and neverExpires exclude each other");
    }
    const json = {
      name,
      scopes,
      sandbox_id: options.sandboxId,
      label_selector: options.labelSelector,
      ttl_s: options.ttlS,
      never_expires: on(options.neverExpires),
    };
    return this.#http.json({ method: "POST", path: "/v1/tokens", json, options });
  }

  revoke(tokenId: string, options?: RequestOptions): Promise<TokenRevoked> {
    return this.#http.json({ method: "DELETE", path: `/v1/tokens/${segment(tokenId, "tokenId")}`, options });
  }
}
