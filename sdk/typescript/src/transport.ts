/** Where the daemon is, and one request to it over `fetch`. */
import { readFileSync } from "node:fs";
import { apiError, ConnectionError, HomeSandboxError, ProtocolError, TimeoutError } from "./errors.ts";
import type { ApiError } from "./errors.ts";
import { parseObject } from "./stream.ts";
import type { JsonObject } from "./stream.ts";

export const VERSION = "1.1.0";
const DEFAULT_URL = "http://127.0.0.1:7420";
const DEFAULT_TIMEOUT_MS = 60_000;
/** The largest answer of an error status that is read. */
const MAX_ERROR_BODY = 64 * 1024;

/** What every method takes beside its own options. */
export interface RequestOptions {
  /** Gives the request up; the method then throws the signal's reason. */
  signal?: AbortSignal;
  /**
   * How long one wait for the daemon may last, in milliseconds, instead of the client's `timeoutMs` (or of a longer
   * default, for requests that do their work before they answer). null waits forever.
   */
  timeoutMs?: number | null;
}

export interface ClientOptions {
  /** Default: the environment's `HSBX_URL`, else `http://127.0.0.1:7420`. */
  baseUrl?: string;
  /** Default: the environment's `HSBX_TOKEN`, else the content of `tokenFile`. */
  token?: string;
  /** A file that holds the token. Default: the one the environment's `HSBX_TOKEN_FILE` names. */
  tokenFile?: string;
  /** How long one wait for the daemon may last. Default 60000; null waits forever. */
  timeoutMs?: number | null;
  /** Used instead of the global `fetch`. */
  fetch?: typeof fetch;
}

export interface Request {
  method: string;
  /** Percent-encoded. */
  path: string;
  query?: [string, string][];
  json?: JsonObject;
  bytes?: Uint8Array;
  accept?: string;
  options?: RequestOptions | undefined;
  /** For when the caller names no `timeoutMs`. */
  defaultTimeoutMs?: number;
}

function findToken(o: ClientOptions): string {
  let token = o.token ?? (process.env["HSBX_TOKEN"] || undefined);
  if (token === undefined) {
    const path = o.tokenFile ?? (process.env["HSBX_TOKEN_FILE"] || undefined);
    if (path === undefined) {
      throw new TypeError("no API token: pass token or tokenFile, or set HSBX_TOKEN or HSBX_TOKEN_FILE");
    }
    token = readFileSync(path, "utf8").replace(/[\r\n]+$/, "");
  }
  if (token === "") throw new TypeError("the API token is empty");
  // Anything else could end the header it is sent in. The value is never part of the message.
  if (!/^[!-~]+$/.test(token)) {
    throw new TypeError("the API token must be printable ASCII without spaces or line breaks");
  }
  return token;
}

function checkUrl(given: string): string {
  const url = given.replace(/\/+$/, "");
  const bad = (why: string) => new TypeError(`baseUrl ${why}`);
  if (!/^https?:\/\/[^/]/i.test(url) || !/^[!-~]+$/.test(url)) throw bad("must be http://host[:port] or https://host[:port]");
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw bad("is not a URL");
  }
  if (parsed.username || parsed.password) throw bad("must not hold credentials; pass token");
  if (/[?#]/.test(url)) throw bad("must not have a query or a fragment");
  return url;
}

/**
 * `value` as one path segment. `.` and `..` survive percent-encoding (and `fetch` would resolve even `%2e%2e`), so they
 * would name another route.
 */
export function segment(value: string | number, what = "id"): string {
  const s = String(value);
  if (s === "" || s === "." || s === "..") throw new TypeError(`not a valid ${what}: ${JSON.stringify(s)}`);
  return encodeURIComponent(s);
}

/**
 * Node's own `fetch` gives up on 300 s of silence, headers or body, whatever its caller wants: too early for a quiet
 * command or a base build. This lifts that limit, and leaves the waiting to `timeoutMs`. Elsewhere it does nothing.
 */
function patient(): object {
  void globalThis.Response; // Node loads its fetch, and with it the dispatcher, on first use.
  type Dispatcher = { dispatch(options: object, handler: unknown): boolean };
  const known = globalThis as unknown as Record<symbol, Dispatcher | undefined>;
  const own = known[Symbol.for("undici.globalDispatcher.2")] ?? known[Symbol.for("undici.globalDispatcher.1")];
  if (typeof own?.dispatch !== "function") return {};
  return {
    dispatcher: {
      dispatch: (options: object, handler: unknown) =>
        own.dispatch({ ...options, headersTimeout: 0, bodyTimeout: 0 }, handler),
    },
  };
}

/** The clock and the caller's signal of one request. */
class Watch {
  readonly #controller = new AbortController();
  readonly #signal: AbortSignal | undefined;
  readonly #ms: number | null;
  #timer: ReturnType<typeof setTimeout> | undefined;
  #late = false;
  readonly #onAbort = () => this.#controller.abort();

  constructor(signal: AbortSignal | undefined, ms: number | null) {
    signal?.throwIfAborted();
    this.#signal = signal;
    this.#ms = ms;
    signal?.addEventListener("abort", this.#onAbort);
  }

  get signal(): AbortSignal {
    return this.#controller.signal;
  }

  /** One wait begins. */
  start(): void {
    if (this.#ms === null) return;
    this.#timer = setTimeout(() => {
      this.#late = true;
      this.#controller.abort();
    }, this.#ms);
  }

  /** It ended. */
  stop(): void {
    clearTimeout(this.#timer);
  }

  end(): void {
    this.stop();
    this.#signal?.removeEventListener("abort", this.#onAbort);
  }

  /** What to throw when this watch, and not the network, ended the request; undefined otherwise. */
  reason(): { error: unknown } | undefined {
    if (this.#signal?.aborted) return { error: this.#signal.reason };
    if (this.#late) return { error: new TimeoutError("home-sandboxd did not answer in time") };
    return undefined;
  }
}

/** An answer with a body still to read. */
export class Answer {
  readonly headers: Headers;
  readonly #chunks: AsyncGenerator<Uint8Array>;

  constructor(headers: Headers, chunks: AsyncGenerator<Uint8Array>) {
    this.headers = headers;
    this.#chunks = chunks;
  }

  /** The body as it comes. Leaving the loop closes the connection. */
  chunks(): AsyncGenerator<Uint8Array> {
    return this.#chunks;
  }

  /** The body, or no more than about `limit` bytes of it. */
  async bytes(limit = Infinity): Promise<Uint8Array> {
    const parts: Uint8Array[] = [];
    let size = 0;
    for await (const part of this.#chunks) {
      parts.push(part);
      size += part.length;
      if (size >= limit) break;
    }
    const out = new Uint8Array(size);
    let at = 0;
    for (const part of parts) {
      out.set(part, at);
      at += part.length;
    }
    return out;
  }
}

/** Redirects are not followed, so the token goes to `baseUrl` and nowhere else. */
export class Transport {
  readonly baseUrl: string;
  readonly #token: string;
  readonly #timeoutMs: number | null;
  readonly #fetch: typeof fetch | undefined;

  constructor(o: ClientOptions) {
    this.baseUrl = checkUrl(o.baseUrl ?? (process.env["HSBX_URL"] || DEFAULT_URL));
    this.#token = findToken(o);
    this.#timeoutMs = o.timeoutMs === undefined ? DEFAULT_TIMEOUT_MS : o.timeoutMs;
    this.#fetch = o.fetch;
  }

  #redact(s: string): string {
    return s.replaceAll(this.#token, "<redacted>");
  }

  /** Sends `r`; its answer when the status is 2xx, else throws its error. */
  async open(r: Request): Promise<Answer> {
    const given = r.options?.timeoutMs;
    const watch = new Watch(r.options?.signal, given !== undefined ? given : (r.defaultTimeoutMs ?? this.#timeoutMs));
    const headers: Record<string, string> = {
      accept: r.accept ?? "application/json",
      authorization: `Bearer ${this.#token}`,
      "user-agent": `home-sandbox-typescript/${VERSION}`,
    };
    let body: string | Uint8Array | undefined;
    if (r.json !== undefined) {
      body = JSON.stringify(r.json);
      headers["content-type"] = "application/json";
    } else if (r.bytes !== undefined) {
      body = r.bytes;
      headers["content-type"] = "application/octet-stream";
    }
    const query = (r.query ?? []).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&");
    const url = `${this.baseUrl}${r.path}${query ? `?${query}` : ""}`;
    const init = { method: r.method, headers, body: body as BodyInit | undefined, redirect: "manual", signal: watch.signal };
    let response: Response;
    watch.start();
    try {
      response = this.#fetch
        ? await this.#fetch(url, init as RequestInit)
        : await fetch(url, { ...init, ...patient() } as RequestInit);
    } catch (e) {
      watch.end();
      throw this.#failure(e, watch);
    }
    watch.stop();
    const answer = new Answer(response.headers, this.#body(response, watch));
    if (response.status < 200 || response.status > 299) {
      throw this.#statusError(response.status, await answer.bytes(MAX_ERROR_BODY));
    }
    return answer;
  }

  async *#body(response: Response, watch: Watch): AsyncGenerator<Uint8Array> {
    const reader = response.body?.getReader();
    try {
      while (reader) {
        watch.start();
        const { done, value } = await reader.read();
        watch.stop();
        if (done) return;
        yield value;
      }
    } catch (e) {
      throw this.#failure(e, watch);
    } finally {
      watch.end();
      // Closes the connection when there is more to come: a command still running is killed by it.
      reader?.cancel().catch(() => {});
    }
  }

  /** What an exception of `fetch` or of a body's reader means here. */
  #failure(e: unknown, watch: Watch): unknown {
    const reason = watch.reason();
    if (reason) return reason.error;
    if (e instanceof HomeSandboxError) return e;
    // Not passed on as `cause`: it may hold the request, and with it the token.
    const cause = (e as { cause?: { code?: unknown; message?: unknown } } | undefined)?.cause;
    const code = typeof cause?.code === "string" ? cause.code : "";
    const detail = this.#redact(code || String(cause?.message ?? (e as Error | undefined)?.message ?? e));
    if (/^UND_ERR_(CONNECT|HEADERS|BODY)_TIMEOUT$/.test(code)) {
      return new TimeoutError(`home-sandboxd did not answer in time (${code})`);
    }
    if (code.startsWith("HPE_")) return new ProtocolError(`the answer is not HTTP: ${code}`);
    return new ConnectionError(`the connection to ${this.baseUrl} failed: ${detail}`);
  }

  /** From `{"error": {"code", "message", ...}}`, `{"error": "code", "message"}` or anything else. */
  #statusError(status: number, body: Uint8Array): ApiError {
    const text = this.#redact(new TextDecoder().decode(body));
    let v: JsonObject | undefined;
    try {
      v = parseObject(text, "the answer");
    } catch {
      v = undefined;
    }
    let fields: JsonObject = {};
    if (typeof v?.["error"] === "string") {
      const { error, ...rest } = v;
      fields = { ...rest, code: error };
    } else if (typeof v?.["error"] === "object" && v["error"] !== null) {
      fields = v["error"] as JsonObject;
    }
    const { code, message, ...extra } = fields;
    return apiError(
      status,
      typeof code === "string" ? code : `http_${status}`,
      typeof message === "string" ? message : v === undefined ? text.trim().slice(0, 300) : "",
      extra,
    );
  }

  async bytes(r: Request): Promise<Uint8Array> {
    return (await this.open(r)).bytes();
  }

  async text(r: Request): Promise<string> {
    return new TextDecoder().decode(await this.bytes(r));
  }

  async json<T>(r: Request): Promise<T> {
    return parseObject(await this.text(r), "the answer") as T;
  }

  toJSON(): object {
    return { baseUrl: this.baseUrl };
  }
}
