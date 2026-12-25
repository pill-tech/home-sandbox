/** What the conformance cases do not reach. Run by tests/py/test_sdks_conformance.py: node --test, nothing installed. */
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { RequestListener } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { inspect } from "node:util";
import { ApiError, HomeSandboxClient, parseNdjson, parseSse, ProtocolError, TimeoutError } from "../src/index.ts";

const TOKEN = "unit-token-0123456789abcdef"; // secret-scan: allow
for (const k of Object.keys(process.env)) if (k.startsWith("HSBX_")) delete process.env[k];

async function* pieces(bytes: Uint8Array, size: number): AsyncGenerator<Uint8Array> {
  for (let i = 0; i < bytes.length; i += size) yield bytes.subarray(i, i + size);
}

async function all<T>(events: AsyncIterable<T>): Promise<T[]> {
  const out: T[] = [];
  for await (const e of events) out.push(e);
  return out;
}

const utf8 = (s: string) => new TextEncoder().encode(s);

async function serving<T>(listener: RequestListener, use: (url: string) => Promise<T>): Promise<T> {
  const server = createServer(listener).listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  try {
    return await use(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
  } finally {
    server.closeAllConnections();
    server.close();
  }
}

test("server-sent events, cut anywhere", async () => {
  const text =
    "\ufeff: hello\n\nevent: a\ndata: {\"v\":\ndata: \"é€😀\"}\n\n: keepalive\r\n\r\nid: 7\r\nretry: 5\r\nevent: b\r\n" +
    'data:{"type":"own"}\r\n\r\nevent: gone\n\ndata: {"n":1}\r\rdata: {"cut":true}\n';
  const want = [{ v: "é€😀", type: "a" }, { type: "own" }, { n: 1 }];
  for (const size of [1, 2, 3, 5, 1000]) assert.deepEqual(await all(parseSse(pieces(utf8(text), size))), want);
  await assert.rejects(all(parseSse(pieces(utf8("data: [1]\n\n"), 4))), ProtocolError);
  await assert.rejects(all(parseSse(pieces(utf8("data: {\n\n"), 4))), ProtocolError);
});

test("lines of JSON, cut anywhere", async () => {
  const text = '{"a":"é😀"}\r\n\n  {"b":1}\n{"cut":';
  for (const size of [1, 2, 3, 1000]) {
    assert.deepEqual(await all(parseNdjson(pieces(utf8(text), size))), [{ a: "é😀" }, { b: 1 }]);
  }
  await assert.rejects(all(parseNdjson(pieces(utf8("nope\n"), 2))), ProtocolError);
});

test("a stream's parser ends with its signal", async () => {
  const stop = new AbortController();
  let cancelled = false;
  const body = new ReadableStream<Uint8Array>({
    start: (c) => c.enqueue(utf8('{"a":1}\n')),
    cancel: () => {
      cancelled = true;
    },
  });
  const seen: unknown[] = [];
  await assert.rejects(async () => {
    for await (const e of parseNdjson(body, { signal: stop.signal })) {
      seen.push(e);
      setTimeout(() => stop.abort(new Error("enough")), 5);
    }
  }, /enough/);
  assert.deepEqual(seen, [{ a: 1 }]);
  await new Promise((resolve) => setTimeout(resolve, 5));
  assert.equal(cancelled, true);
});

test("where the token comes from", () => {
  const dir = mkdtempSync(join(tmpdir(), "hsbx-"));
  try {
    const sent = async (options: object) => {
      let got: string | null = null;
      const client = new HomeSandboxClient({
        ...options,
        fetch: async (_url, init) => {
          got = new Headers(init?.headers).get("authorization");
          return new Response("{}");
        },
      });
      return client.health().then(() => got);
    };
    const [a, b] = [join(dir, "a"), join(dir, "b")];
    writeFileSync(a, "from-a\r\n");
    writeFileSync(b, "from-b\n");
    assert.throws(() => new HomeSandboxClient(), /no API token/);
    return (async () => {
      process.env["HSBX_TOKEN_FILE"] = b;
      assert.equal(await sent({}), "Bearer from-b");
      assert.equal(await sent({ tokenFile: a }), "Bearer from-a");
      process.env["HSBX_TOKEN"] = "from-env";
      assert.equal(await sent({ tokenFile: a }), "Bearer from-env");
      assert.equal(await sent({ token: "given" }), "Bearer given");
    })().finally(() => {
      delete process.env["HSBX_TOKEN"];
      delete process.env["HSBX_TOKEN_FILE"];
      rmSync(dir, { recursive: true });
    });
  } catch (e) {
    rmSync(dir, { recursive: true });
    throw e;
  }
});

test("bad options are refused, without the token in the message", () => {
  for (const token of ["", "two words", `${TOKEN}\r\nX-Other: 1`, "t\u00f6ken"]) {
    assert.throws(
      () => new HomeSandboxClient({ token }),
      (e: Error) => e instanceof TypeError && (token === "" || !e.message.includes(token.slice(0, 5))),
    );
  }
  for (const baseUrl of ["", "ftp://h", "h:7420", "http://u:p@h", "http://h?x=1", "http://h#x", "http://h/a b", "http://"]) {
    assert.throws(() => new HomeSandboxClient({ token: TOKEN, baseUrl }), TypeError, baseUrl);
  }
  assert.equal(new HomeSandboxClient({ token: TOKEN, baseUrl: "https://h:1/api//" }).baseUrl, "https://h:1/api");
  assert.equal(new HomeSandboxClient({ token: TOKEN }).baseUrl, "http://127.0.0.1:7420");
});

test("the token shows up nowhere", async () => {
  const client = new HomeSandboxClient({
    token: TOKEN,
    fetch: async () => {
      throw new TypeError("fetch failed", { cause: new Error(`bad header Bearer ${TOKEN}`) });
    },
  });
  const sandbox = client.attach("work");
  const failure = await client.health().catch((e: unknown) => e);
  for (const v of [client, sandbox, failure, client.sandboxes, sandbox.files]) {
    const shown = [inspect(v, { depth: 9, showHidden: true }), JSON.stringify(v), String(v)].join("\n");
    assert.ok(!shown.includes(TOKEN), shown);
  }
  assert.match(String(failure), /ConnectionError: .*<redacted>/);
});

test("a signal gives a request up, with its own reason", async () => {
  await serving(
    () => {},
    async (baseUrl) => {
      const client = new HomeSandboxClient({ token: TOKEN, baseUrl });
      const stop = new AbortController();
      setTimeout(() => stop.abort(new Error("changed my mind")), 20);
      await assert.rejects(client.health({ signal: stop.signal }), /changed my mind/);
      await assert.rejects(client.health({ signal: AbortSignal.abort(new Error("before")) }), /before/);
      await assert.rejects(client.health({ timeoutMs: 20 }), TimeoutError);
    },
  );
});

test("timeoutMs is about one wait, not the whole stream", async () => {
  await serving(
    (_req, res) => {
      res.writeHead(200, { "content-type": "application/x-ndjson" });
      let n = 0;
      const timer = setInterval(() => {
        n += 1;
        res.write(n < 6 ? '{"type":"stdout","b64":"eA=="}\n' : '{"type":"exit","code":0,"timed_out":false}\n');
        if (n === 6) {
          clearInterval(timer);
          res.end();
        }
      }, 60);
    },
    async (baseUrl) => {
      const sandbox = new HomeSandboxClient({ token: TOKEN, baseUrl }).attach("work");
      assert.equal((await sandbox.exec(["x"], { timeoutMs: 250 })).stdoutText, "xxxxx");
      await assert.rejects(sandbox.exec(["x"], { timeoutMs: 20 }), TimeoutError);
    },
  );
});

test("leaving a stream closes its connection", async () => {
  let closed: () => void = () => {};
  const hungUp = new Promise<void>((resolve) => {
    closed = resolve;
  });
  await serving(
    (req, res) => {
      req.socket.once("close", closed);
      res.writeHead(200, { "content-type": "application/x-ndjson" });
      res.write('{"type":"stdout","b64":"eA=="}\n');
    },
    async (baseUrl) => {
      const sandbox = new HomeSandboxClient({ token: TOKEN, baseUrl }).attach("work");
      for await (const e of sandbox.execStream(["x"])) {
        assert.equal(e.type, "stdout");
        break;
      }
      await hungUp;
    },
  );
});

test("a handle disposes of its sandbox", async () => {
  const seen: string[] = [];
  let status = 200;
  const client = new HomeSandboxClient({
    token: TOKEN,
    fetch: async (url, init) => {
      seen.push(`${init?.method} ${new URL(String(url)).pathname}`);
      return new Response(status === 200 ? "{}" : '{"error":{"code":"x","message":"m"}}', { status });
    },
  });
  const dispose = () => client.attach("work")[Symbol.asyncDispose]();
  await dispose();
  status = 404;
  await dispose();
  status = 409;
  await assert.rejects(dispose(), ApiError);
  assert.deepEqual(seen, Array(3).fill("DELETE /v1/sandboxes/work"));
});
