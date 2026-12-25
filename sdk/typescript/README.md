# home-sandbox (TypeScript)

Client of `home-sandboxd`: Firecracker microVM sandboxes on a host you own. Node.js 20+, `fetch`, no dependencies.

It is not on npm yet. Build it from the repository:

```sh
git clone https://github.com/pill-tech/home-sandbox && cd home-sandbox/sdk/typescript
npm install && npm run build                    # needs only the TypeScript compiler
cd /your/project && npm install /path/to/home-sandbox/sdk/typescript
export HSBX_URL=http://127.0.0.1:7420           # the default
export HSBX_TOKEN_FILE=~/.config/hsbx/token     # or HSBX_TOKEN
```

Node.js 22.18+ also runs the sources as they are, without a build: `import { ... } from ".../sdk/typescript/src/index.ts"`.

```ts
import { HomeSandboxClient } from "home-sandbox";

const client = new HomeSandboxClient();
const out = await client.withSandbox({ base: "dev" }, (sb) => sb.exec(["uname", "-a"]));  // destroyed afterwards
console.log(out.stdoutText);
```

With `await using`, the sandbox is destroyed at the end of the block:

```ts
await using sb = await client.sandboxes.create({ base: "dev" });
for await (const e of sb.execStream(["make", "test"])) {
  if (e.type === "stdout") process.stdout.write(e.data!);
}
```

## Sandboxes

```ts
await client.sandboxes.create({ base: "dev", name: "work", persistent: true, labels: { team: "a" } });
const sb = client.attach("work");                                  // one that exists, by id or name
(await client.sandboxes.list({ state: "running", labels: { team: "a" } })).sandboxes;
await sb.stop(); await sb.resume(); await sb.delete({ force: true });
await client.sandboxes.bulkKill({ job: "ci-42" }, { dryRun: true }); // by label; disks included
```

## Commands, files, processes, endpoints

```ts
const r = await sb.exec(["sh", "-c", "make 2>&1"], { env: { CI: "1" }, cwd: "/workspace", timeoutS: 600 });
r.exitCode; r.stdout; r.stdoutText; r.timedOut;                    // a non-zero exit code is no exception

await sb.files.write("src/main.js", "console.log('hi')\n", { parents: true });
(await sb.files.read("src/main.js")).text;
for await (const change of sb.files.watch("src", { recursive: true })) console.log(change);

const p = await sb.processes.start(["node", "server.js"]);         // goes on without this client
for await (const e of sb.processes.output(p.id, { follow: false })) console.log(e.type, e.data);

const { url } = await sb.openEndpoint(8000);                       // holds its key: treat it as a secret
await sb.revokeEndpoint(8000);
```

## Bases and tokens

```ts
await client.bases.build("python:3.13");                           // any linux/amd64 OCI image; the base python-3.13
await client.warmBases.save(sb, "deps");                           // then: { fromWarm: "deps" }
const t = await client.tokens.create("ci", ["exec", "files"], { sandboxId: sb.id, ttlS: 3600 }); // t.token, shown once
```

## Errors

`ApiError` (`status`, `code`, `message`, `extra`) with a class per status: `BadRequestError` 400, `UnauthorizedError` 401,
`ForbiddenError` 403, `NotFoundError` 404, `ConflictError` 409, `PayloadTooLargeError` 413, `RateLimitError` 429,
`UnsupportedError` 501, `CapacityError` 503. Beside it `ConnectionError`, `TimeoutError` and `ProtocolError`. All are
`HomeSandboxError`.

## Good to know

- **Names:** options are camelCase; answers are the daemon's JSON as it came, so `next_cursor` and not `nextCursor`.
- **Token:** `token`, else `HSBX_TOKEN`, else `tokenFile`, else `HSBX_TOKEN_FILE`. So an `HSBX_TOKEN` in the environment
  wins over `tokenFile`. It is in no error and no `JSON.stringify`, and redirects are not followed.
- **Every method** takes `signal` and `timeoutMs`: how long one wait for the daemon may last (60000), not a whole call;
  requests that do their work before they answer wait longer. `timeoutS` of `exec` and `bases.build` is the command's or
  build's own limit, enforced by the daemon.
- **Older daemons:** `files`, `processes`, `tokens`, `metrics`, `bulkKill` and `revokeEndpoint` need a daemon that has
  them; another answers `NotFoundError` (`no such route`).
- `src/generated.ts` comes from [`api/openapi.yaml`](../../api/openapi.yaml): run `scripts/generate-sdks.py` after a change.
