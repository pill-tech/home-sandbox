#!/usr/bin/env python3
"""A mock home-sandboxd on 127.0.0.1 for the SDK conformance suite: every route of the API with fixed answers.

  mock_server.py [--port N]      prints `listening http://127.0.0.1:PORT`, then serves until stdin ends

It keeps just enough state for a create, a wait and a delete to make sense, and it writes streams in awkward pieces
(lines, characters and events cut anywhere, keepalive comments between them). Some sandbox names always fail in one
way: see FAULTS. Beside the API:

  GET  /__conformance/requests   every request since the last reset, with the status and JSON it was answered with
  POST /__conformance/reset      the state and the record from scratch
"""
import argparse
import base64
import copy
import json
import re
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

TOKEN = "conformance-token-0123456789abcdef"  # secret-scan: allow
WORK, KEEPER = "sbx_00000000000000aa", "sbx_00000000000000ab"
PROC, DONE = "proc_" + "0a" * 16, "proc_" + "0b" * 16
SHA_A, SHA_B = "a1" * 32, "b2" * 32
SOURCE = {"oci_ref": "python:3.13", "oci_digest": "sha256:" + SHA_B, "platform": "linux/amd64",
          "built_at": "2026-01-02T03:04:05Z", "layer_count": 4, "working_dir": "/app", "user": "app"}

# GET /v1/sandboxes/<name>: (status, body); a str is sent as it is.
FAULTS = {
    "bad-request": (400, {"error": {"code": "invalid_input", "message": "ttl_s out of range"}}),
    "forbidden": (403, {"error": {"code": "forbidden", "message": "the token lacks the scope read"}}),
    "absent": (404, {"error": {"code": "not_found", "message": "no such sandbox"}}),
    "no-method": (405, ""),
    "flat-error": (409, {"error": "sandbox_stopping", "message": "still stopping", "retry_s": 2}),
    "too-large": (413, {"error": {"code": "payload_too_large", "message": "over the cap"}}),
    "rate-limited": (429, {"error": {"code": "too_many_requests", "message": "16 streams are open"}}),
    "broken": (500, {"error": {"code": "internal", "message": "unexpected"}}),
    "old-guest": (501, {"error": {"code": "unsupported", "message": "the guest agent predates this"}}),
    "proxy-page": (502, "<html>bad gateway</html>"),
    "paused": (503, {"error": {"code": "provider_paused", "message": "paused"}}),
    "not-json": (200, "<html>hello</html>"),
    "redirect": (302, ""),
}


def health():
    h = {k: 0 for k in (
        "endpoints_private endpoints_public vcpu_allocated resume_reserve_vms ram_allocated_mib vmm_overhead_mib "
        "ram_starting_mib starting_vms balloon_reclaim_pulses_total balloon_reclaim_reclaimed_mib_total "
        "balloon_reclaim_errors_total fsck_runs_total fsck_repairs_total fsck_failures_total ws_drain_peer_total "
        "ws_drain_timeout_total ws_drain_cap_total snapshots_bytes active_committed_bytes active_caps_bytes "
        "stopped_allocated_bytes trash_pending trash_unlinked_total proactive_evictions_total "
        "persistent_used_bytes").split()}
    h.update(ok=True, paused=False, pool_ok=True, endpoints_enabled=True, vcpu_budget=16, active_vms=1, max_vms=12,
             resume_max_vms=14, resume_vcpu_budget=20, resume_ram_budget_mib=20480, ram_budget_mib=16384,
             mem_available_mib=24000, host_reserve_mib=2048, mem_admittable_mib=None, balloon_free_page_reporting=True,
             balloon_reclaim_enabled=True, balloon_reclaim_active=False, balloon_reclaim_last_tick_at=None,
             disk_free_pct=55.5, disk_floor_pct=10, snapshots_budget_bytes=1 << 34, snap_budget_pct=20,
             warm_base_count=1, stopped_vms=1, active_budget_bytes=1 << 38, active_budget_pct=70,
             tier2_evict_high_pct=85, tier2_evict_low_pct=75, persistent_vms=1, persistent_cap_bytes=1 << 36,
             confinement={"landlock": "enforced", "landlock_abi": 6, "cgroup_v2": "enforced"}, fs_type="btrfs",
             version="1.1.0")
    return h


def sandbox(sid, name, state, persistent=False, image="dev", labels=None, **more):
    return {"id": sid, "state": state, "thread": "", "project": None, "image": image,
            "up_s": 5 if state == "running" else 0, "cpu": 2, "vcpu": 2, "ram_gb": 2, "mem_gb": 2, "disk_gb": 10,
            "error": None, "ttl_s": None, "inbound": "home-only", "isolated": False, "persistent": persistent,
            "needs_fsck": False, "name": name, "labels": labels or {}, "base": image, **more}


def process(pid, state="running"):
    done = state == "exited"
    return {"id": pid, "cmd": ["make", "test"], "cwd": "/workspace", "pid": 412, "state": state,
            "exit_code": 3 if done else None, "signal": None, "started_at": 1767323045,
            "exited_at": 1767323050 if done else None, "retain_until": 1767323350 if done else None,
            "buffer_bytes": 1048576, "buffered_bytes": 11, "tail_cursor": 0, "head_cursor": 11, "dropped_bytes": 0,
            "stdin_open": not done}


def token(name, scopes, **more):
    return {"id": "tok_00000000000000d1", "name": name, "scopes": sorted(set(scopes)), "sandbox_id": None,
            "label_selector": None, "created_at": 1767323045, "expires_at": 1767409445, **more}


def b64(data):
    return base64.b64encode(data).decode()


def entry(path, kind="file", size=5, mode=0o644, **more):
    return {"path": path, "name": path.rsplit("/", 1)[-1], "kind": kind, "size": size, "mode": mode,
            "mtime_ms": 1767323045678, **more}


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        self.requests = []
        self.next = 0xC1
        self.polls = {}
        self.sandboxes = {
            WORK: sandbox(WORK, "work", "running", labels={"team": "a", "note": "k=v & more"}),
            KEEPER: sandbox(KEEPER, "keeper", "stopped", persistent=True),
        }

    def find(self, ref):
        for sid, s in self.sandboxes.items():
            if ref in (sid, s["name"]):
                return s
        return None


class Fail(Exception):
    def __init__(self, status, code, message, **extra):
        super().__init__(code)
        self.status, self.body = status, {"error": {"code": code, "message": message, **extra}}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "mock-home-sandboxd"

    def log_message(self, *a):
        pass

    # -- plumbing

    def reply(self, status, body, ctype=None, headers=None):
        self.rec["status"] = status
        if isinstance(body, (dict, list)):
            self.rec["answer"] = copy.deepcopy(body)
            body, ctype = json.dumps(body).encode(), ctype or "application/json"
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype or "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, str(v))
        if "Content-Length" not in (headers or {}):
            self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def stream(self, ctype, data, step=7, end=True):
        """`data` chunked in pieces of `step` bytes; without `end` the connection breaks off instead."""
        self.rec["status"] = 200
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for i in range(0, len(data), step):
            piece = data[i:i + step]
            self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
        if end:
            self.wfile.write(b"0\r\n\r\n")
        self.close_connection = True

    def ndjson(self, frames, end=True):
        self.rec["events"] = frames
        self.stream("application/x-ndjson", "".join(json.dumps(f, ensure_ascii=False) + "\n" for f in frames).encode(),
                    end=end)

    def sse(self, events, end=True):
        """The events with a comment before each, and by turns LF, CR LF and `data:` over several lines."""
        self.rec["events"] = events
        out = "retry: 1000\n\n"
        for i, e in enumerate(events):
            nl = "\r\n" if i % 2 else "\n"
            text = json.dumps(e, indent=1 if i % 3 == 1 else None, ensure_ascii=False)
            out += f": keepalive{nl}{nl}event: {e['type']}{nl}"
            out += "".join(f"data: {ln}{nl}" for ln in text.split("\n")) + nl
        self.stream("text/event-stream", out.encode(), step=5, end=end)

    def handle_any(self):
        try:
            self.route_any()
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any

    def route_any(self):
        st = self.server.state
        url = urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        if url.path == "/__conformance/reset":
            self.rec = {}
            with st.lock:
                st.reset()
            return self.reply(200, {"ok": True})
        if url.path == "/__conformance/requests":
            self.rec = {}
            with st.lock:
                seen = copy.deepcopy(st.requests)
            return self.reply(200, {"requests": seen})
        ctype = self.headers.get("Content-Type")
        self.rec = {"method": self.command, "path": url.path,
                    "query": [list(p) for p in parse_qsl(url.query, keep_blank_values=True, strict_parsing=bool(url.query))],
                    "accept": self.headers.get("Accept"), "content_type": ctype}
        if ctype == "application/json":
            self.rec["json"] = json.loads(raw)
        elif raw:
            self.rec["body_b64"] = b64(raw)
        with st.lock:
            st.requests.append(self.rec)
        if self.headers.get_all("Authorization") != [f"Bearer {TOKEN}"]:
            return self.reply(401, {"error": {"code": "unauthorized", "message": "no valid bearer token"}})
        self.st, self.q = st, dict(self.rec["query"])
        self.body = self.rec.get("json") if isinstance(self.rec.get("json"), dict) else {}
        self.raw = raw
        for method, rx, name in ROUTES:
            m = re.fullmatch(rx, url.path)
            if m and method == self.command:
                try:
                    return getattr(self, name)(*[unquote(g) for g in m.groups()])
                except Fail as f:
                    return self.reply(f.status, f.body)
        if any(re.fullmatch(rx, url.path) for _, rx, _ in ROUTES):
            return self.reply(405, b"")
        return self.reply(404, {"error": {"code": "not_found", "message": "no such route"}})

    def sb(self, ref, running=True):
        s = self.st.find(ref)
        if s is None:
            raise Fail(404, "not_found", "no such sandbox")
        if running and s["state"] != "running":
            raise Fail(409, "not_running", "the sandbox is not running")
        return s

    # -- host, sandboxes

    def r_health(self):
        self.reply(200, health())

    def r_metrics(self):
        self.reply(200, "# TYPE home_sandbox_sandboxes gauge\nhome_sandbox_sandboxes{state=\"running\"} 1\n# EOF\n",
                   "application/openmetrics-text; version=1.0.0; charset=utf-8", {"Cache-Control": "no-store"})

    def r_list(self):
        rows = [s for s in self.st.sandboxes.values()
                if self.q.get("state") in (None, s["state"])
                and self.q.get("persistent") in (None, "true" if s["persistent"] else "false")
                and self.q.get("base") in (None, s["base"]) and self.q.get("name") in (None, s["name"])
                and all(s["labels"].get(v.partition("=")[0]) == v.partition("=")[2]
                        for k, v in self.rec["query"] if k == "label")]
        rows = [s for s in rows if s["id"] > self.q.get("cursor", "")]
        limit = int(self.q.get("limit", 100))
        page = rows[:limit]
        self.reply(200, {"sandboxes": page, "next": page[-1]["id"] if len(rows) > limit else None})

    def r_create(self):
        b = self.body
        if b["image"] == "nope":
            raise Fail(400, "unknown_image", "no base or warm base of that name")
        if b["image"] == "full":
            raise Fail(507, "persistent_quota_exceeded", "over the ceiling", used_bytes=90, cap_bytes=80)
        if b.get("name") and self.st.find(b["name"]):
            raise Fail(409, "name_conflict", "that name is taken")
        with self.st.lock:
            sid = "sbx_%016x" % self.st.next
            self.st.next += 1
            s = sandbox(sid, b.get("name"), "starting", b.get("persistent", False), b["image"], b.get("labels"))
            s.update(ttl_s=b.get("ttl_s"), inbound=b.get("inbound") or "home-only", isolated=bool(b.get("isolated")))
            self.st.sandboxes[sid] = s
        self.reply(201, {"id": sid, "state": "starting", "name": s["name"], "persistent": s["persistent"]})

    def r_count(self):
        self.reply(200, {"active": 1, "stopped": 1, "persistent": 1, "ephemeral": 1, "max_vms": 12,
                         "resume_max_vms": 14})

    def r_get(self, ref):
        if ref in FAULTS:
            status, body = FAULTS[ref]
            return self.reply(status, body, headers={"Location": "/v1/health"} if status == 302 else None)
        if ref == "leaky":
            # A daemon that echoes what it was sent: no client may pass the token on.
            raise Fail(500, "internal", "bad header: " + self.headers["Authorization"], sent=TOKEN)
        if ref == "slow":
            time.sleep(1.5)
        if ref == "cut-short":
            self.close_connection = True
            return self.reply(200, "{\"id\":", "application/json", {"Content-Length": "4096"})
        s = self.sb(ref, running=False)
        # Starting for one look, then running; a sandbox of the base `crashy` fails instead.
        if s["state"] == "starting":
            seen = self.st.polls[s["id"]] = self.st.polls.get(s["id"], 0) + 1
            if seen > 1:
                s["state"], s["error"] = ("failed", "the guest exited") if s["image"] == "crashy" else ("running", None)
        self.reply(200, s)

    def r_patch(self, ref):
        s = self.sb(ref, running=False)
        s.update({k: v for k, v in self.body.items() if k in ("persistent", "name", "labels", "ttl_s")})
        self.reply(200, s)

    def r_delete(self, ref):
        s = self.sb(ref, running=False)
        if s["persistent"] and self.q.get("force") != "true":
            raise Fail(409, "persistent_sandbox", "destroying a persistent sandbox needs force=true")
        with self.st.lock:
            del self.st.sandboxes[s["id"]]
        self.reply(200, {"id": s["id"], "state": "destroyed"})

    def r_stop(self, ref):
        s = self.sb(ref, running=False)
        s["state"] = "stopped"
        self.reply(200, {"id": s["id"], "state": "stopped"})

    r_kill = r_stop

    def r_resume(self, ref):
        s = self.sb(ref, running=False)
        if s["state"] == "running":
            return self.reply(200, {"id": s["id"], "state": "running"})
        s["state"] = "starting"
        self.reply(202, {"id": s["id"], "state": "starting"})

    def r_rebase(self, ref):
        s = self.sb(ref, running=False)
        if not s["persistent"]:
            raise Fail(409, "not_persistent", "only a persistent sandbox can be rebased")
        old, s["base"] = s["base"], self.body["target_base"]
        self.reply(200, {**s, "rebased": True, "mode": self.body.get("mode", "workspace_only"), "previous_base": old,
                         "previous_base_sha256": None, "base_sha256": SHA_A})

    def r_bulk_kill(self):
        dry, force = self.body.get("dry_run", False), self.body.get("force", False)
        hit = [s for s in self.st.sandboxes.values()
               if all(s["labels"].get(k) == v for k, v in self.body["labels"].items())]
        gone = [s["id"] for s in hit if force or not s["persistent"]]
        self.reply(200, {"dry_run": dry, "matched": len(hit), "killed_count": 0 if dry else len(gone),
                         "would_kill_count": len(gone) if dry else 0, "skipped_count": len(hit) - len(gone),
                         "failed_count": 0, "killed": [] if dry else gone, "would_kill": gone if dry else [],
                         "skipped": [{"id": s["id"], "name": s["name"], "persistent": True, "state": s["state"],
                                      "reason": "persistent_sandbox"} for s in hit if s["id"] not in gone],
                         "failed": []})

    # -- exec, archives, endpoints

    def r_exec(self, ref):
        self.sb(ref)
        b = self.body
        cmd = b["cmd"]
        out = lambda d, s="stdout": {"type": s, "b64": b64(d)}  # noqa: E731
        ended = lambda code, late=False: {"type": "exit", "code": code, "timed_out": late}  # noqa: E731
        if cmd[0] == "echo":
            frames = [out((" ".join(cmd[1:]) + "\n").encode()), ended(0)]
        elif cmd[0] == "mixed":
            text = "héllo wörld\n".encode()
            frames = [out(text[:2]), out(b"warn: \xff\n", "stderr"), out(text[2:]), {"type": "later-addition"}, ended(3)]
        elif cmd[0] == "env":
            frames = [out(json.dumps({"env": b.get("env", {}), "cwd": b.get("cwd")}, sort_keys=True).encode()), ended(0)]
        elif cmd[0] == "cat":
            frames = [out(base64.b64decode(b.get("stdin_b64") or "")), ended(0)]
        elif cmd[0] == "sleep":
            frames = [{"type": "timeout", "after_s": b["timeout_s"]}, ended(137, True)]
        elif cmd[0] == "spam":
            frames = [out(b"0123456789abcdef" * 64) for _ in range(int(cmd[1]))] + [out(b"last words", "stderr"), ended(1)]
        elif cmd[0] == "lost":
            frames = [out(b"partial"), {"type": "error", "code": "agent_lost", "message": "the guest agent went away"}]
        elif cmd[0] == "cut":
            return self.ndjson([out(b"partial")], end=len(cmd) > 1)
        else:
            raise Fail(400, "bad_request", "no such mock command")
        self.ndjson(frames)

    def r_signal_exec(self, ref, exec_id):
        s = self.sb(ref)
        self.reply(200, {"id": s["id"], "exec_id": exec_id, "signal": self.body["signal"], "delivered": True})

    def r_sync(self, ref):
        self.sb(ref)
        data = b"tar of " + (self.body.get("path") or "/workspace").encode()
        wrong = self.body.get("path") == "/lies"
        self.reply(200, data, "application/x-tar", {"X-Sync-Bytes": len(data) + (1 if wrong else 0)})

    def r_export(self, ref):
        s = self.sb(ref, running=False)
        self.reply(200, b"\x28\xb5\x2f\xfd zstd tar", "application/zstd",
                   {"Content-Disposition": f'attachment; filename="{s["id"]}-export.tar.zst"', "X-Export-Format": "tar.zst"})

    def r_endpoint(self, ref):
        s = self.sb(ref)
        if self.body.get("public"):
            raise Fail(403, "inbound_closed", "the sandbox was not created with inbound: open")
        self.reply(200, {"url": f"https://sandbox.example.test:7443/{s['id']}/{self.body['port']}/?_token=key",
                         "port": self.body["port"], "public": False, "private": True, "lifetime": "until_stopped"})

    def r_revoke(self, ref, port):
        self.sb(ref, running=False)
        self.reply(200, {"port": int(port), "public": self.q.get("public") == "true", "revoked": True,
                         "was_open": port == "8080"})

    # -- files

    def want_path(self):
        p = self.q.get("path", ".") if self.command != "POST" else self.body["path"]
        if p.startswith("missing"):
            raise Fail(404, "file_not_found", "no such path in the workspace")
        return p

    def f_stat(self, ref):
        self.sb(ref)
        p = self.want_path()
        if p == "link" and self.q.get("follow_symlinks") != "true":
            return self.reply(200, entry(p, "symlink", 8, 0o777, link_target="notes/a b.txt"))
        self.reply(200, entry(p))

    def f_list(self, ref):
        self.sb(ref)
        rows = [entry("notes", "dir", 0, 0o755), entry("notes/a b.txt"), entry("notes/é.txt", size=2)]
        if self.q.get("recursive") != "true":
            rows = rows[:1]
        at, limit = int(self.q.get("cursor", "0")), int(self.q.get("limit", 500))
        more = at + limit < len(rows)
        self.reply(200, {"path": self.want_path(), "entries": rows[at:at + limit],
                         "next_cursor": str(at + limit) if more else None, "truncated": False})

    def f_read(self, ref):
        self.sb(ref)
        data = bytes(range(256)) if self.want_path() == "bin" else "héllo wörld\n".encode()
        at, limit = int(self.q.get("offset", 0)), int(self.q.get("limit", 1 << 24))
        part = data[at:at + limit]
        self.reply(200, part, "application/octet-stream",
                   {"X-File-Size": len(data), "X-File-Offset": at,
                    "X-File-Truncated": "true" if at + len(part) < len(data) else "false",
                    "X-File-Mtime-Ms": 1767323045678})

    def f_write(self, ref):
        self.sb(ref)
        p = self.want_path()
        if p == "there" and self.q.get("exclusive") == "true":
            raise Fail(409, "already_exists", "the path exists")
        self.reply(200, entry(p, size=len(self.raw), mode=int(self.q.get("mode", "644"), 8)))

    def f_mkdir(self, ref):
        self.sb(ref)
        self.reply(201, entry(self.want_path(), "dir", 0, int(self.body.get("mode") or "755", 8)))

    def f_move(self, ref):
        self.sb(ref)
        if self.body["to"] == "there" and not self.body.get("overwrite"):
            raise Fail(409, "already_exists", "the path exists")
        self.reply(200, entry(self.body["to"]))

    def f_remove(self, ref):
        self.sb(ref)
        p = self.q["path"]
        if p.startswith("missing"):
            if self.q.get("force") != "true":
                raise Fail(404, "file_not_found", "no such path in the workspace")
            return self.reply(200, {"path": p, "removed": False})
        self.reply(200, {"path": p, "removed": True})

    def f_watch(self, ref):
        self.sb(ref)
        events = [
            {"type": "ready", "watch_id": 1, "root": self.want_path(), "watched_dirs": 2, "overflow": False},
            {"type": "change", "seq": 1, "kind": "create", "path": "notes/é.txt", "entry_type": "file",
             "ts_ms": 1767323045678},
            {"type": "overflow", "seq": 2, "kind": "overflow", "path": ".", "reason": "stream_backpressure",
             "dropped": 12, "ts_ms": 1767323045679},
        ]
        if self.q.get("path") == "going":
            events.append({"type": "root_removed", "seq": 3, "kind": "root_removed", "path": "going",
                           "ts_ms": 1767323045680})
        else:
            events.append({"type": "error", "code": "agent_lost", "message": "the sandbox stopped"})
        self.sse(events)

    # -- processes

    def proc(self, ref, pid):
        self.sb(ref)
        if pid not in (PROC, DONE):
            raise Fail(404, "process_not_found", "no such detached process")
        return process(pid, "exited" if pid == DONE else "running")

    def p_list(self, ref):
        self.sb(ref)
        rows = [process(PROC)] + ([process(DONE, "exited")] if self.q.get("include_exited") != "false" else [])
        self.reply(200, {"processes": rows})

    def p_start(self, ref):
        self.sb(ref)
        p = process(PROC)
        p.update(cmd=self.body["cmd"], cwd=self.body.get("cwd") or "/workspace", buffered_bytes=0, head_cursor=0,
                 buffer_bytes=self.body.get("buffer_bytes") or 1048576, stdin_open=self.body.get("stdin_open", True))
        self.reply(201, p)

    def p_get(self, ref, pid):
        self.reply(200, self.proc(ref, pid))

    def p_delete(self, ref, pid):
        p = self.proc(ref, pid)
        if p["state"] == "running" and self.q.get("force") != "true":
            raise Fail(409, "conflict", "the process still runs")
        self.reply(200, {"id": self.st.find(ref)["id"], "proc_id": pid, "killed": p["state"] == "running"})

    def p_output(self, ref, pid):
        p = self.proc(ref, pid)
        text = "héllo\nerr\n".encode()  # stdout to 7, stderr from there
        cursor, follow = int(self.q.get("cursor", 0)), self.q.get("follow") != "false"
        if cursor > len(text):
            raise Fail(400, "invalid_input", "cursor is beyond head_cursor")
        first = max(cursor, 2) if cursor == 1 else cursor  # byte 0 and 1 count as gone for cursor=1
        events = [{"type": "attached", "proc_id": pid, "state": p["state"], "requested_cursor": cursor,
                   "start_cursor": first, "head_cursor": len(text), "truncated": first != cursor,
                   "dropped_bytes": first - cursor, "exit_code": p["exit_code"]}]
        for a, z, name in ((0, 2, "stdout"), (2, 7, "stdout"), (7, 11, "stderr")):
            a = max(a, first)
            if a < z:
                events.append({"type": "output", "stream": name, "offset": a, "next_offset": z, "b64": b64(text[a:z])})
        if follow and p["state"] == "running":
            events.append({"type": "error", "code": "agent_lost", "message": "the sandbox stopped"})
        elif p["state"] == "exited":
            events.append({"type": "exit", "exit_code": 3, "next_cursor": len(text)})
        else:
            events.append({"type": "end", "next_cursor": len(text)})
        self.sse(events)

    def p_stdin(self, ref, pid):
        p = self.proc(ref, pid)
        if p["state"] == "exited":
            raise Fail(409, "conflict", "the process has exited")
        data = base64.b64decode(self.body["b64"]) if self.body.get("b64") else (self.body.get("text") or "").encode()
        self.reply(200, {"written": len(data), "eof": self.body.get("eof", False)})

    def p_signal(self, ref, pid):
        self.proc(ref, pid)
        self.reply(200, {"id": self.st.find(ref)["id"], "proc_id": pid, "signal": self.body["signal"], "delivered": True})

    # -- bases, warm bases, tokens

    def b_list(self):
        self.reply(200, {"bases": [{"name": "dev", "bytes": 1000, "sha256": SHA_A, "pinned_by": [KEEPER]},
                                   {"name": "python-3.13", "bytes": 500, "sha256": SHA_B, "pinned_by": [], "source": SOURCE}],
                         "pinned_store": [{"sha256": SHA_A, "size_bytes": 1000, "aliases": ["dev"],
                                           "pinned_by": [KEEPER]}]})

    def b_gc(self):
        self.reply(200, {"removed": [SHA_B], "freed_bytes": 500, "kept": 1})

    def b_build(self):
        if self.body["name"] == "dev" and not self.body.get("replace"):
            raise Fail(409, "base_exists", "a base of that name exists")
        if self.body["from_image"].startswith("nowhere/"):
            raise Fail(422, "base_build_failed", "the image could not be pulled")
        self.reply(201, {"name": self.body["name"], "sha256": SHA_B, "bytes": 500, "unpacked_bytes": 1500,
                         "replaced": self.body.get("replace", False),
                         "source": {**SOURCE, "oci_ref": self.body["from_image"]}})

    def w_list(self):
        self.reply(200, {"bases": [{"name": "deps", "base_image": "dev", "gb": 0.5, "logical_bytes": 900,
                                    "allocated_bytes": 800, "compressed_bytes": 300, "saved_at": 1767323045,
                                    "last_used_at": 1767323050}], "next": None})

    def w_save(self):
        s = self.sb(self.body["sandbox_id"], running=False)
        if self.body["name"] == "big" and not self.body.get("allow_slow_freeze"):
            raise Fail(409, "snapshot_requires_stop", "stop it first", allocated_bytes=None, limit_bytes=536870912)
        self.reply(201, {"name": self.body["name"], "base_image": s["base"], "base_sha256": SHA_A,
                         "sandbox_id": s["id"], "state": s["state"], "logical_bytes": 900, "allocated_bytes": 800,
                         "compressed_bytes": 300, "frozen": True, "reflinked": True})

    def w_delete(self, name):
        self.reply(200, {"name": name, "state": "deleted", "existed": name == "deps"})

    def t_list(self):
        rows = [token("ci", ["read", "exec"], revoked_at=None, last_used_at=None)]
        if self.q.get("include_revoked") == "true":
            rows.append(token("old", ["read"], id="tok_00000000000000d0", revoked_at=1767323046, last_used_at=1767323045))
        self.reply(200, {"tokens": rows})

    def t_create(self):
        b = self.body
        made = token(b["name"], b["scopes"], token="hsbx_tok_00000000000000d1_" + "0c" * 32,
                     label_selector=b.get("label_selector"))
        if b.get("sandbox_id"):
            made["sandbox_id"] = self.sb(b["sandbox_id"], running=False)["id"]
        if b.get("never_expires"):
            made["expires_at"] = None
        elif b.get("ttl_s"):
            made["expires_at"] = made["created_at"] + b["ttl_s"]
        self.reply(201, made, headers={"Cache-Control": "no-store"})

    def t_revoke(self, tid):
        self.reply(200, {"id": tid, "state": "revoked", "revoked_at": 1767323046})


S, P = r"/v1/sandboxes/([^/]+)", r"/v1/sandboxes/([^/]+)/processes/([^/]+)"
ROUTES = [
    ("GET", "/v1/health", "r_health"), ("GET", "/metrics", "r_metrics"),
    ("GET", "/v1/sandboxes", "r_list"), ("POST", "/v1/sandboxes", "r_create"),
    ("GET", "/v1/sandboxes/count", "r_count"), ("POST", "/v1/sandboxes/bulk-kill", "r_bulk_kill"),
    ("GET", S, "r_get"), ("PATCH", S, "r_patch"), ("DELETE", S, "r_delete"),
    ("POST", S + "/stop", "r_stop"), ("POST", S + "/kill", "r_kill"), ("POST", S + "/resume", "r_resume"),
    ("POST", S + "/rebase", "r_rebase"), ("POST", S + "/exec", "r_exec"),
    ("POST", S + "/exec/([^/]+)/signal", "r_signal_exec"), ("POST", S + "/sync", "r_sync"),
    ("POST", S + "/export", "r_export"), ("POST", S + "/endpoints", "r_endpoint"),
    ("DELETE", S + r"/endpoints/([0-9]+)", "r_revoke"),
    ("GET", S + "/files/stat", "f_stat"), ("GET", S + "/files/list", "f_list"), ("GET", S + "/files/content", "f_read"),
    ("PUT", S + "/files/content", "f_write"), ("POST", S + "/files/mkdir", "f_mkdir"),
    ("POST", S + "/files/move", "f_move"), ("DELETE", S + "/files", "f_remove"), ("GET", S + "/files/watch", "f_watch"),
    ("GET", S + "/processes", "p_list"), ("POST", S + "/processes", "p_start"), ("GET", P, "p_get"),
    ("DELETE", P, "p_delete"), ("GET", P + "/output", "p_output"), ("POST", P + "/stdin", "p_stdin"),
    ("POST", P + "/signal", "p_signal"),
    ("GET", "/v1/bases", "b_list"), ("DELETE", "/v1/bases/gc", "b_gc"), ("POST", "/v1/bases/build", "b_build"),
    ("GET", "/v1/warm-bases", "w_list"), ("POST", "/v1/warm-bases", "w_save"),
    ("DELETE", "/v1/warm-bases/([^/]+)", "w_delete"),
    ("GET", "/v1/tokens", "t_list"), ("POST", "/v1/tokens", "t_create"), ("DELETE", "/v1/tokens/([^/]+)", "t_revoke"),
]


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # No name lookups: HTTPServer asks for the host's own name otherwise, which can take seconds without a network.
    server_name = "127.0.0.1"

    def server_bind(self):
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind(self.server_address)
        self.server_address = self.socket.getsockname()
        self.server_port = self.server_address[1]

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            super().handle_error(request, client_address)


def start(port=0):
    """A running mock: (server, base URL)."""
    srv = Server(("127.0.0.1", port), Handler)
    srv.state = State()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="The mock home-sandboxd of the SDK conformance suite.")
    ap.add_argument("--port", type=int, default=0)
    server, base = start(ap.parse_args().port)
    print(f"listening {base}", flush=True)
    sys.stdin.read()
    server.shutdown()
