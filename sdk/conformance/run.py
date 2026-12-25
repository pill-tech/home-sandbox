#!/usr/bin/env python3
"""run.py: the conformance suite of the SDKs and `hsbx`: every adapter runs cases.json against mock_server.py.

  run.py [--adapters LIST] [--hsbx PATH] [--node PATH] [--verbose]

  --adapters LIST   of python-sync, python-async, typescript, cli (default: all four)
  --hsbx PATH       the hsbx binary the cli adapter runs (default orchestrator/target/debug/hsbx)
  --node PATH       the Node.js that runs the TypeScript sources as they are (>= 22.6; default: node)
  --verbose         every case, not only the failed ones

An adapter only does what a case says and tells what came of it; all judging is here. An adapter that was asked for
and cannot run is a failure, never a skip. `n/a` counts the cases hsbx has no command or tool for, each with its reason
(`no_cli`) in cases.json. Exit: 0 everything passed, 1 something did not, 2 a usage error.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import mock_server  # noqa: E402

ADAPTERS = ("python-sync", "python-async", "typescript", "cli")
TIMEOUT_S = 300


def mismatch(want, got, at="result"):
    """Why `got` is not what `want` says; None when it is. An object may have more keys, a list no more items."""
    if isinstance(want, dict):
        if not isinstance(got, dict):
            return f"{at}: {got!r} is not an object"
        for k, v in want.items():
            if k not in got:
                return f"{at}.{k}: missing"
            why = mismatch(v, got[k], f"{at}.{k}")
            if why:
                return why
        return None
    if isinstance(want, list):
        if not isinstance(got, list) or len(got) != len(want):
            return f"{at}: {len(got) if isinstance(got, list) else got!r} items, not {len(want)}"
        return next((w for w in (mismatch(a, b, f"{at}[{i}]") for i, (a, b) in enumerate(zip(want, got))) if w), None)
    same = got == want and isinstance(got, bool) == isinstance(want, bool)
    return None if same else f"{at}: {got!r}, not {want!r}"


def wrong_requests(want, got):
    """Requests are compared whole: nothing more, nothing less, bodies to the last field."""
    names = [f"{r['method']} {r['path']}" for r in got]
    if [f"{r['method']} {r['path']}" for r in want] != names:
        return f"requests: {names}, not {[r['method'] + ' ' + r['path'] for r in want]}"
    for i, (w, g) in enumerate(zip(want, got)):
        if sorted(w["query"]) != sorted(g["query"]):
            return f"requests[{i}].query: {g['query']!r}, not {w['query']!r}"
        for k in ("json", "body_b64"):
            if w.get(k) != g.get(k):
                return f"requests[{i}].{k}: {g.get(k)!r}, not {w.get(k)!r}"
        for k in ("accept", "content_type"):
            if k in w and w[k] != g.get(k):
                return f"requests[{i}].{k}: {g.get(k)!r}, not {w[k]!r}"
    return None


def judge(case, out):
    """Why this SDK result is not what the case expects; None when it is."""
    want = case.get("error")
    if want is not None:
        got = out.get("error")
        if got is None:
            return f"no error, but {json.dumps(out.get('result'), ensure_ascii=False)[:200]}"
        never = want.get("never")
        if never and (mock_server.TOKEN if never == "$token" else never) in json.dumps(got):
            return "the error holds the token"
        if want.get("message_has", "") not in got["message"]:
            return f"error.message: {got['message']!r} lacks {want['message_has']!r}"
        why = mismatch({k: v for k, v in want.items() if k not in ("never", "message_has", "extra")}, got, "error")
        if why is None and "extra" in want and got.get("extra") != want["extra"]:
            why = f"error.extra: {got.get('extra')!r}, not {want['extra']!r}"
    elif "error" in out:
        return f"{out['error']['type']}: {out['error']['message']}"
    else:
        why = mismatch(case["expect"], out["result"])
    if why is None and "requests" in case:
        why = wrong_requests(case["requests"], out["requests"])
    return why


def judge_cli(case, out):
    want = case["cli"]
    never = want.get("never")
    said = {k: v for k, v in out.items() if k != "requests"}  # those are the mock's own notes
    if never and (mock_server.TOKEN if never == "$token" else never) in json.dumps(said):
        return "the output holds the token"
    if "mcp" in want:
        for k in ("result", "tool_error", "rpc_error"):
            if k in want:
                if k not in out:
                    return f"no {k}, but {json.dumps(out, ensure_ascii=False)[:300]}"
                why = mismatch(want[k], out[k], k)
                if why:
                    return why
    else:
        if out["exit"] != want["exit"]:
            return f"exit {out['exit']}, not {want['exit']}: {out['stderr'][:300]}"
        for k in ("json", "lines", "error"):
            if k in want:
                why = mismatch(want[k], out.get(k), k)
                if why:
                    return why
        for k in ("stdout", "stdout_b64"):
            if k in want and out.get(k) != want[k]:
                return f"{k}: {out.get(k)!r}, not {want[k]!r}"
    requests = want.get("requests", case.get("requests"))
    return wrong_requests(requests, out["requests"]) if requests is not None else None


def node_version(node):
    try:
        v = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=30, check=True).stdout
        return tuple(int(x) for x in v.strip().lstrip("v").split("-")[0].split("."))
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def node_flags(version):
    """What makes this Node.js run TypeScript sources; None when it cannot."""
    if version is None or version < (22, 6, 0):
        return None
    by_default = version >= (23, 6, 0) or (22, 18, 0) <= version < (23, 0, 0)
    return ["--disable-warning=ExperimentalWarning"] + ([] if by_default else ["--experimental-strip-types"])


def command(adapter, a, url):
    tail = ["--url", url]
    if adapter.startswith("python-"):
        return [sys.executable, os.path.join(HERE, "run_python.py"), "--mode", adapter.split("-")[1]] + tail
    if adapter == "cli":
        if not os.access(a.hsbx, os.X_OK):
            raise RuntimeError(f"no hsbx at {a.hsbx} (cargo build --bin hsbx, or --hsbx PATH)")
        return [sys.executable, os.path.join(HERE, "run_cli.py"), "--hsbx", a.hsbx] + tail
    version = node_version(a.node)
    flags = node_flags(version)
    if flags is None:
        raise RuntimeError(f"{a.node}: " + ("not found" if version is None else f"{version} is older than 22.6"))
    return [a.node, *flags, os.path.join(HERE, "run_typescript.ts")] + tail


def run_adapter(adapter, a, cases):
    """(passed, failures, n/a) of one adapter, against a mock of its own."""
    server, url = mock_server.start()
    # Nothing of the caller's setup: no profile, no proxy, no token.
    with tempfile.TemporaryDirectory() as home:
        env = {k: v for k, v in os.environ.items() if not k.startswith("HSBX_") and not k.lower().endswith("_proxy")}
        env.update(HOME=home, XDG_CONFIG_HOME=home, HSBX_TOKEN=mock_server.TOKEN, PYTHONDONTWRITEBYTECODE="1")
        try:
            r = subprocess.run(command(adapter, a, url), capture_output=True, text=True, encoding="utf-8", env=env,
                               timeout=TIMEOUT_S, cwd=home)
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as e:
            return 0, [("(start)", str(e))], 0
        finally:
            server.shutdown()
            server.server_close()
    out, failures = {}, []
    for line in r.stdout.splitlines():
        try:
            v = json.loads(line)
            out[v["name"]] = v
        except (ValueError, KeyError, TypeError):
            failures.append(("(output)", f"not a result: {line[:200]}"))
    if r.returncode != 0:
        failures.append(("(exit)", f"exit {r.returncode}: {r.stderr.strip()[-1500:]}"))
    passed = na = 0
    lost = []
    for case in cases:
        if adapter == "cli" and "cli" not in case:
            na += 1
            continue
        got = out.get(case["name"])
        if got is None:
            lost.append(case["name"])
            continue
        why = (judge_cli if adapter == "cli" else judge)(case, got)
        if why:
            failures.append((case["name"], why))
        else:
            passed += 1
        if a.verbose:
            print(f"{'FAIL' if why else 'ok  '}  {adapter}: {case['name']}")
    if lost:
        failures += [(lost[0], f"no result, nor for the {len(lost) - 1} after it")] * len(lost)
    return passed, failures, na


def load_cases():
    with open(os.path.join(HERE, "cases.json"), encoding="utf-8") as f:
        cases = json.load(f)["cases"]
    names = [c["name"] for c in cases]
    for c in cases:
        if names.count(c["name"]) != 1 or ("cli" in c) == bool(c.get("no_cli")) or ("expect" in c) == ("error" in c):
            raise SystemExit(f"cases.json: {c['name']}: not unique, or not exactly one of cli/no_cli and expect/error")
    return cases


def main(argv=None):
    ap = argparse.ArgumentParser(description="The conformance suite of the Home Sandbox SDKs and hsbx.")
    ap.add_argument("--adapters", default=",".join(ADAPTERS))
    ap.add_argument("--hsbx", default=os.path.join(ROOT, "orchestrator", "target", "debug", "hsbx"))
    ap.add_argument("--node", default="node")
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args(argv)
    a.hsbx = os.path.abspath(a.hsbx)
    picked = [x for x in a.adapters.split(",") if x]
    unknown = [x for x in picked if x not in ADAPTERS]
    if unknown or not picked:
        ap.error(f"--adapters: {', '.join(unknown) or 'none given'} (of {', '.join(ADAPTERS)})")
    cases = load_cases()
    rows, bad = [], False
    # Each has a process and a mock of its own, so they can run side by side.
    with ThreadPoolExecutor(len(picked)) as pool:
        results = list(pool.map(lambda adapter: run_adapter(adapter, a, cases), picked))
    for adapter, (passed, failures, na) in zip(picked, results):
        for name, why in dict.fromkeys(failures):
            print(f"FAIL  {adapter}: {name}: {why}")
        bad = bad or bool(failures) or not passed
        rows.append((adapter, str(passed), str(len(failures)), str(na), "FAIL" if failures or not passed else "PASS"))
    print(f"{'ADAPTER':<14}{'PASSED':>8}{'FAILED':>8}{'N/A':>6}  RESULT")
    for r in rows:
        print(f"{r[0]:<14}{r[1]:>8}{r[2]:>8}{r[3]:>6}  {r[4]}")
    print(f"conformance: {'FAIL' if bad else 'PASS'} ({len(picked)} adapters, {len(cases)} cases)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
