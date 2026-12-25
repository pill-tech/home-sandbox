/**
 * Runs the conformance cases with the TypeScript SDK and prints what came of each, one JSON object per line.
 *
 *   HSBX_TOKEN=... node run_typescript.ts --url URL [--cases PATH]
 *
 * It judges nothing: run.py starts it, compares and reports.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  ApiError,
  ExecResult,
  FileReadResult,
  HomeSandboxClient,
  HomeSandboxError,
  Sandbox,
} from "../typescript/src/index.ts";

type Args = Record<string, unknown>;
interface Case {
  name: string;
  call: string;
  args?: Args;
  on?: string;
  take?: number;
  body?: string;
  client?: Args;
}

/** The arguments a method takes by position; the rest are its options. */
const POSITIONAL: Record<string, string[]> = {
  "client.sandboxes.get": ["sandbox"],
  "client.sandboxes.update": ["sandbox"],
  "client.sandboxes.stop": ["sandbox"],
  "client.sandboxes.kill": ["sandbox"],
  "client.sandboxes.resume": ["sandbox"],
  "client.sandboxes.rebase": ["sandbox"],
  "client.sandboxes.delete": ["sandbox"],
  "client.sandboxes.bulk_kill": ["labels"],
  "client.bases.build": ["from_image"],
  "client.warm_bases.save": ["sandbox", "name"],
  "client.warm_bases.delete": ["name"],
  "client.tokens.create": ["name", "scopes"],
  "client.tokens.revoke": ["token_id"],
  "sb.exec": ["cmd"],
  "sb.exec_stream": ["cmd"],
  "sb.signal_exec": ["exec_id", "signal"],
  "sb.open_endpoint": ["port"],
  "sb.revoke_endpoint": ["port"],
  "sb.files.stat": ["path"],
  "sb.files.list": ["path"],
  "sb.files.read": ["path"],
  "sb.files.write": ["path", "data"],
  "sb.files.mkdir": ["path"],
  "sb.files.move": ["src", "dst"],
  "sb.files.remove": ["path"],
  "sb.files.watch": ["path"],
  "sb.processes.start": ["cmd"],
  "sb.processes.get": ["proc_id"],
  "sb.processes.output": ["proc_id"],
  "sb.processes.stdin": ["proc_id"],
  "sb.processes.signal": ["proc_id", "signal"],
  "sb.processes.delete": ["proc_id"],
};

class FromTheBlock extends Error {}

const camel = (s: string) => s.replace(/_([a-z0-9])/g, (_, c: string) => c.toUpperCase());
const snake = (s: string) => s.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);

/** A case's argument: `{"$b64": ...}` is bytes. */
function given(v: unknown): unknown {
  if (typeof v === "object" && v !== null && "$b64" in v) return new Uint8Array(Buffer.from(String(v.$b64), "base64"));
  return v;
}

const bytes = (v: Uint8Array) => ({ $b64: Buffer.from(v).toString("base64") });

/** A result as JSON, named as Python names it: bytes as `{"$b64": ...}`, a handle by its id. */
function shown(v: unknown): unknown {
  if (v instanceof Uint8Array) return bytes(v);
  if (v instanceof Sandbox) return { id: v.id };
  if (v instanceof ExecResult) return named(v, ["stdoutText", "stderrText"]);
  if (v instanceof FileReadResult) return named(v, ["text"]);
  if (typeof v === "object" && v !== null && "data" in v) return { ...v, data: shown(v.data) };
  return v;
}

function named(v: object, getters: string[]): Args {
  const all = v as Args;
  return Object.fromEntries([...Object.keys(v), ...getters].map((k) => [snake(k), shown(all[k])]));
}

function failed(e: unknown): Args {
  if (!(e instanceof Error)) throw e;
  const type =
    e instanceof FromTheBlock ? "other" : e instanceof HomeSandboxError ? e.name : e instanceof TypeError ? "invalid" : "";
  if (!type) throw e;
  const out: Args = { type, message: e.message, text: `${e} ${JSON.stringify(e)} ${e.stack}` };
  if (e instanceof ApiError) Object.assign(out, { status: e.status, code: e.code, extra: e.extra });
  return out;
}

async function block(client: HomeSandboxClient, c: Case, options: Args): Promise<unknown> {
  return client.withSandbox(options, async (sb) => {
    if (c.body === "raise") throw new FromTheBlock("from the block");
    if (c.body === "persist-and-raise") {
      await sb.update({ persistent: true });
      throw new FromTheBlock("from the block");
    }
    if (c.body === "delete") {
      await sb.delete();
      return { id: sb.id };
    }
    return { id: sb.id, stdout: (await sb.exec(["echo", "hi"])).stdoutText };
  });
}

async function run(c: Case, url: string): Promise<unknown> {
  const { base_url: baseUrl = url, token, timeout_s: timeoutS } = c.client ?? {};
  const client = new HomeSandboxClient({
    baseUrl: String(baseUrl),
    ...(token === undefined ? {} : { token: String(token) }),
    ...(timeoutS === undefined ? {} : { timeoutMs: Number(timeoutS) * 1000 }),
  });
  const args = Object.fromEntries(Object.entries(c.args ?? {}).map(([k, v]) => [k, given(v)]));
  const names = POSITIONAL[c.call] ?? [];
  const positional = names.map((n) => args[n]);
  const rest = Object.entries(args).filter(([k]) => !names.includes(k));
  const options = Object.fromEntries(rest.map(([k, v]) => [camel(k), v]));
  if (c.call === "client.sandbox") return block(client, c, options);

  const [first, ...path] = c.call.split(".");
  const method = camel(path.pop() ?? "");
  let target = (first === "client" ? client : client.attach(c.on ?? "work")) as unknown as Args;
  for (const name of path) target = target[camel(name)] as Args;
  const fn = target[method] as (...a: unknown[]) => unknown;
  const got = await fn.call(target, ...positional, ...(rest.length > 0 ? [options] : []));
  if (typeof got !== "object" || got === null || !(Symbol.asyncIterator in got)) return shown(got);
  const out: unknown[] = [];
  for await (const e of got as AsyncIterable<unknown>) {
    out.push(shown(e));
    if (out.length === c.take) break;
  }
  return out;
}

function option(name: string, fallback = ""): string {
  const at = process.argv.indexOf(name);
  return at < 0 ? fallback : (process.argv[at + 1] ?? fallback);
}

const url = option("--url");
const cases = option("--cases", fileURLToPath(new URL("cases.json", import.meta.url)));
for (const c of (JSON.parse(readFileSync(cases, "utf8")) as { cases: Case[] }).cases) {
  await (await fetch(`${url}/__conformance/reset`, { method: "POST" })).text();
  const out: Args = { name: c.name };
  try {
    out.result = await run(c, url);
  } catch (e) {
    out.error = failed(e);
  }
  out.requests = ((await (await fetch(`${url}/__conformance/requests`)).json()) as { requests: unknown }).requests;
  console.log(JSON.stringify(out));
}
