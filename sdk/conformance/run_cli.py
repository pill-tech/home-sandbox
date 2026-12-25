#!/usr/bin/env python3
"""Runs the conformance cases with the real `hsbx`, as a command (`argv`) or as a tool of `hsbx mcp` (`mcp`), and prints
what came of each, one JSON object per line.

  HSBX_TOKEN=... run_cli.py --hsbx PATH --url URL [--cases PATH]

It judges nothing: run.py starts it, compares and reports.
"""
import argparse
import base64
import json
import os
import subprocess
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))


def ask(url, method="GET"):
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
            urllib.request.Request(url, method=method), timeout=10) as r:
        return json.load(r)


def hsbx(cmd, stdin, env):
    return subprocess.run(cmd, input=stdin, capture_output=True, env=env, timeout=60)


def run_argv(want, base, env):
    r = hsbx(base + ([] if want.get("text") else ["--json"]) + want["argv"], want.get("stdin", "").encode(), env)
    out = {"exit": r.returncode, "stdout": r.stdout.decode("utf-8", "replace"),
           "stdout_b64": base64.b64encode(r.stdout).decode(), "stderr": r.stderr.decode("utf-8", "replace")}
    lines = []
    for text, into in ((out["stdout"], lines), (out["stderr"], None)):
        for ln in text.splitlines():
            try:
                v = json.loads(ln)
            except ValueError:
                continue
            if into is not None:
                into.append(v)
            elif isinstance(v, dict) and "error" in v:
                out["error"] = v["error"]
    out["lines"], out["json"] = lines, lines[0] if len(lines) == 1 else None
    return out


def run_mcp(want, base, env):
    """One session: the handshake, one call, the end of stdin."""
    messages = [
        {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "conformance", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": "call", "method": "tools/call",
         "params": {"name": want["mcp"], "arguments": want["arguments"]}},
    ]
    r = hsbx(base + ["mcp"], "".join(json.dumps(m) + "\n" for m in messages).encode(), env)
    out = {"exit": r.returncode, "stderr": r.stderr.decode("utf-8", "replace")}
    answers = [json.loads(ln) for ln in r.stdout.decode().splitlines()]
    if [a.get("id") for a in answers] != [0, "call"]:
        return {**out, "answers": answers}
    last = answers[1]
    if "error" in last:
        out["rpc_error"], out["rpc_message"] = last["error"]["code"], last["error"]["message"]
        return out
    value = json.loads(last["result"]["content"][0]["text"])
    if last["result"]["isError"]:
        out["tool_error"] = value["error"]
    else:
        out["result"] = value
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hsbx", required=True)
    ap.add_argument("--url", required=True)
    ap.add_argument("--cases", default=os.path.join(HERE, "cases.json"))
    a = ap.parse_args()
    with open(a.cases, encoding="utf-8") as f:
        cases = json.load(f)["cases"]
    for case in cases:
        if "cli" not in case:
            continue
        ask(a.url + "/__conformance/reset", "POST")
        options = case.get("client", {})
        env = dict(os.environ)
        if "token" in options:
            env["HSBX_TOKEN"] = options["token"]
        base = [a.hsbx, "--url", options.get("base_url", a.url)]
        out = (run_mcp if "mcp" in case["cli"] else run_argv)(case["cli"], base, env)
        out["name"] = case["name"]
        out["requests"] = ask(a.url + "/__conformance/requests")["requests"]
        print(json.dumps(out), flush=True)


if __name__ == "__main__":
    main()
