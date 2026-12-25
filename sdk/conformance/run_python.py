#!/usr/bin/env python3
"""Runs the conformance cases with the Python SDK and prints what came of each, one JSON object per line.

  HSBX_TOKEN=... run_python.py --mode sync|async --url URL [--cases PATH]

It judges nothing: run.py starts it, compares and reports.
"""
import argparse
import asyncio
import base64
import dataclasses
import inspect
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "python", "src"))
import home_sandbox as hs  # noqa: E402


class FromTheBlock(Exception):
    pass


def given(v):
    """A case's argument: `{"$b64": ...}` is bytes."""
    return base64.b64decode(v["$b64"]) if isinstance(v, dict) and set(v) == {"$b64"} else v


def shown(v):
    """A result as JSON: bytes as `{"$b64": ...}`, a handle by its id, a dataclass with its text properties."""
    if isinstance(v, (bytes, bytearray)):
        return {"$b64": base64.b64encode(v).decode()}
    if isinstance(v, (hs.Sandbox, hs.AsyncSandbox)):
        return {"id": v.id}
    if dataclasses.is_dataclass(v):
        out = {f.name: shown(getattr(v, f.name)) for f in dataclasses.fields(v)}
        out.update({k: getattr(v, k) for k in ("text", "stdout_text", "stderr_text") if hasattr(v, k)})
        return out
    if isinstance(v, (hs.ExecEvent, hs.ProcessOutputEvent)):
        return {**v, **({"data": shown(v.data)} if "b64" in v else {})}
    return v


def failed(e):
    if isinstance(e, FromTheBlock):
        kind = "other"
    elif isinstance(e, hs.HomeSandboxError):
        kind = type(e).__name__
    elif isinstance(e, (ValueError, TypeError)):
        kind = "invalid"
    else:
        raise e
    out = {"type": kind, "message": str(e), "text": f"{e} {e!r}"}
    if isinstance(e, hs.ApiError):
        out.update(status=e.status, code=e.code, message=e.message, extra=e.extra)
    return out


def ask(url, method="GET"):
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
            urllib.request.Request(url, method=method), timeout=10) as r:
        return json.load(r)


async def settle(v):
    return await v if inspect.isawaitable(v) else v


async def block(client, case, args):
    """`client.sandbox`: what happens in its block depends on the case's `body`."""
    async def body(sb):
        what = case.get("body")
        if what == "raise":
            raise FromTheBlock("from the block")
        if what == "persist-and-raise":
            await settle(sb.update(persistent=True))
            raise FromTheBlock("from the block")
        if what == "delete":
            await settle(sb.delete())
            return {"id": sb.id}
        return {"id": sb.id, "stdout": (await settle(sb.exec(["echo", "hi"]))).stdout_text}

    ctx = client.sandbox(**args)
    if hasattr(ctx, "__aenter__"):
        async with ctx as sb:
            return await body(sb)
    with ctx as sb:
        return await body(sb)


async def events(stream, take):
    out = []
    if hasattr(stream, "__aiter__"):
        async with stream:
            async for e in stream:
                out.append(shown(e))
                if len(out) == take:
                    break
    else:
        with stream:
            for e in stream:
                out.append(shown(e))
                if len(out) == take:
                    break
    return out


async def run(case, cls, url):
    client = cls(**{"base_url": url, **case.get("client", {})})
    args = {k: given(v) for k, v in case.get("args", {}).items()}
    if case["call"] == "client.sandbox":
        return await block(client, case, args)
    first, *path = case["call"].split(".")
    target = client if first == "client" else client.attach(case.get("on", "work"))
    for name in path:
        target = getattr(target, name)
    got = await settle(target(**args))
    if isinstance(got, (hs.EventStream, hs.AsyncEventStream)):
        return await events(got, case.get("take"))
    return shown(got)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=("sync", "async"), required=True)
    ap.add_argument("--url", required=True)
    ap.add_argument("--cases", default=os.path.join(HERE, "cases.json"))
    a = ap.parse_args()
    with open(a.cases, encoding="utf-8") as f:
        cases = json.load(f)["cases"]
    cls = hs.HomeSandboxClient if a.mode == "sync" else hs.AsyncHomeSandboxClient
    for case in cases:
        ask(a.url + "/__conformance/reset", "POST")
        out = {"name": case["name"]}
        try:
            out["result"] = await run(case, cls, a.url)
        except Exception as e:
            out["error"] = failed(e)
        out["requests"] = ask(a.url + "/__conformance/requests")["requests"]
        print(json.dumps(out), flush=True)


if __name__ == "__main__":
    asyncio.run(main())
