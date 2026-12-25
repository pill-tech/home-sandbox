# home-sandbox (Python)

Client of `home-sandboxd`: Firecracker microVM sandboxes on a host you own. Python 3.10+, standard library only, blocking
and asyncio, typed.

```sh
pip install "home-sandbox @ git+https://github.com/pill-tech/home-sandbox#subdirectory=sdk/python"
export HSBX_URL=http://127.0.0.1:7420          # the default
export HSBX_TOKEN_FILE=~/.config/hsbx/token    # or HSBX_TOKEN
```

```python
from home_sandbox import HomeSandboxClient

client = HomeSandboxClient()
with client.sandbox("dev") as sb:              # created, running, destroyed after the block
    print(sb.exec(["uname", "-a"]).stdout_text)
```

```python
import asyncio, sys
from home_sandbox import AsyncHomeSandboxClient

async def main():
    client = AsyncHomeSandboxClient()
    async with client.sandbox("dev") as sb:
        async for e in sb.exec_stream(["make", "test"]):
            if e.type in ("stdout", "stderr"):
                sys.stdout.buffer.write(e.data)      # bytes: a character may be cut in two

asyncio.run(main())
```

Every method below is on both clients; on the asynchronous one, `await` it (streams: `async for`).

## Sandboxes

```python
sb = client.sandboxes.create("dev", name="work", persistent=True, labels={"team": "a"})   # waits until it runs
sb = client.attach("work")                                   # one that exists, by id or name
client.sandboxes.list(state="running", labels={"team": "a"})["sandboxes"]
sb.stop(); sb.resume(); sb.rebase(to="docker"); sb.delete(force=True)
client.sandboxes.bulk_kill({"job": "ci-42"}, dry_run=True)   # by label; disks included
```

## Commands

```python
r = sb.exec(["sh", "-c", "make 2>&1"], env={"CI": "1"}, cwd="/workspace", timeout_s=600, stdin="yes\n")
r.exit_code, r.stdout, r.stdout_text, r.timed_out            # a non-zero exit code is no exception
```

## Files, processes, endpoints

```python
sb.files.write("src/main.py", "print('hi')\n", parents=True)
sb.files.read("src/main.py").text
sb.files.list("src", recursive=True)["entries"]
with sb.files.watch("src", recursive=True) as changes:       # `overflow`: some were missed, list again
    for change in changes: ...

p = sb.processes.start(["python3", "-m", "http.server", "8000"])     # goes on without this client
for e in sb.processes.output(p["id"], follow=False): print(e.type, e.data)
sb.processes.signal(p["id"], 15)

url = sb.open_endpoint(8000)["url"]                          # holds its key: treat it as a secret
sb.revoke_endpoint(8000)
```

## Bases and tokens

```python
client.bases.build("python:3.13")                            # any linux/amd64 OCI image; the base python-3.13
client.warm_bases.save(sb, "deps")                           # then: client.sandbox(from_warm="deps")
t = client.tokens.create("ci", ["exec", "files"], sandbox_id=sb.id, ttl_s=3600)     # t["token"], shown once
```

## Errors

```python
from home_sandbox import ApiError, CapacityError, HomeSandboxError

try:
    client.sandboxes.create("dev")
except CapacityError:            # 503
    ...
except ApiError as e:            # any other refusal
    print(e.status, e.code, e.message, e.extra)
except HomeSandboxError:         # ConnectionError, TimeoutError, ProtocolError
    ...
```

| Status | Class |
|---|---|
| 400, 401, 403, 404 | `BadRequestError`, `UnauthorizedError`, `ForbiddenError`, `NotFoundError` |
| 409, 413, 429 | `ConflictError`, `PayloadTooLargeError`, `RateLimitError` |
| 501, 503 | `UnsupportedError`, `CapacityError` |

## Good to know

- **Token:** `token=`, else `HSBX_TOKEN`, else `token_file=`, else `HSBX_TOKEN_FILE`. So an `HSBX_TOKEN` in the environment
  wins over `token_file=`. It is in no error and no `repr`, redirects are not followed and proxy variables not read.
- **Timeouts:** `timeout_s` (60 s) is how long one wait for the daemon may last, not a whole call; requests that do their
  work before they answer wait longer. Override it for a call with `request_timeout_s`. The `timeout_s` of `exec` and
  `bases.build` is the command's or build's own limit, enforced by the daemon.
- **Refused uploads over `https://`:** when the daemon refuses a large body before it has read it (413, 404), the blocking
  client may raise `ConnectionError` instead of that error. The asyncio client raises the error itself.
- **Older daemons:** `files`, `processes`, `tokens`, `metrics`, `bulk_kill` and `revoke_endpoint` need a daemon that has
  them; another answers `NotFoundError` (`no such route`).
- `_generated.py` comes from [`api/openapi.yaml`](../../api/openapi.yaml): run `scripts/generate-sdks.py` after a change.
