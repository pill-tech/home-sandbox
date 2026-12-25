"""The SDKs: the shared conformance suite (sdk/conformance/run.py), and what its cases do not reach.

The Python adapters always run. The TypeScript ones run where Node.js >= 22.6 is (it runs the sources as they are), the
hsbx one where the binary is: $HSBX_BIN, or orchestrator/target/debug/hsbx. Nothing is installed, nothing is fetched.
"""
import asyncio
import concurrent.futures
import contextlib
import importlib
import inspect
import io
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

from helpers import REPO

try:
    import yaml
except ImportError:  # CI and the build boxes install python3-yaml
    yaml = None

SDK = os.path.join(REPO, "sdk")
sys.path[:0] = [os.path.join(SDK, "python", "src"), os.path.join(SDK, "conformance")]
import home_sandbox as hs  # noqa: E402
import mock_server  # noqa: E402
import run as suite  # noqa: E402
from home_sandbox import _requests, _transport  # noqa: E402

TOKEN = "unit-token-0123456789abcdef"  # secret-scan: allow
NODE = shutil.which("node")
NODE_FLAGS = suite.node_flags(suite.node_version(NODE)) if NODE else None
HSBX = os.environ.get("HSBX_BIN") or os.path.join(REPO, "orchestrator", "target", "debug", "hsbx")
HSBX_THERE = bool(os.environ.get("HSBX_BIN")) or os.access(HSBX, os.X_OK)


def limited(coro, seconds=60):
    """asyncio.run() with a time limit. A test that takes the first connection to its port for the client's fails when
    something else connects first (a sandbox host probes every port that listens), and never hangs."""
    async def go():
        # Not wait_for(): before Python 3.12 it adds a task, and some tests count them.
        late = asyncio.get_running_loop().call_later(seconds, asyncio.current_task().cancel)
        try:
            await coro
        except asyncio.CancelledError:
            raise AssertionError(f"not done in {seconds} s") from None
        finally:
            late.cancel()

    asyncio.run(go())


def conformance(*args):
    r = subprocess.run([sys.executable, os.path.join(SDK, "conformance", "run.py"), *args], capture_output=True,
                       text=True, encoding="utf-8")
    return r.returncode, r.stdout + r.stderr


class Conformance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # One run, in which the adapters go side by side.
        picked = ["python-sync", "python-async"] + (["typescript"] if NODE_FLAGS is not None else []) + (
            ["cli"] if HSBX_THERE else [])
        cls.rc, cls.out = conformance("--adapters", ",".join(picked), "--hsbx", HSBX, "--node", NODE or "node")

    def passed(self, adapter):
        self.assertRegex(self.out, rf"(?m)^{adapter} +[1-9][0-9]* +0 +[0-9]+  PASS$", self.out)

    def test_python(self):
        self.passed("python-sync")
        self.passed("python-async")

    @unittest.skipIf(NODE_FLAGS is None, "no Node.js >= 22.6")
    def test_typescript(self):
        self.passed("typescript")

    @unittest.skipUnless(HSBX_THERE, "no hsbx built")
    def test_cli(self):
        self.passed("cli")

    def test_the_run_as_a_whole(self):
        self.assertEqual(self.rc, 0, self.out)

    @unittest.skipIf(NODE_FLAGS is None, "no Node.js >= 22.6")
    def test_typescript_units(self):
        r = subprocess.run([NODE, *NODE_FLAGS, "--test", os.path.join(SDK, "typescript", "test", "unit.test.ts")],
                           capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_an_adapter_that_cannot_run_is_a_failure(self):
        for args in (("cli", "--hsbx", "/nonexistent"), ("typescript", "--node", "/nonexistent")):
            rc, out = conformance("--adapters", *args)
            self.assertEqual(rc, 1, out)
            self.assertIn("conformance: FAIL", out)
        self.assertEqual(conformance("--adapters", "ruby")[0], 2)


class Judge(unittest.TestCase):
    """The judge is what the suite is worth: it has to say no."""

    CASE = {"expect": {"id": "a", "rows": [{"n": 1}]},
            "requests": [{"method": "POST", "path": "/x", "query": [["a", "1"]], "json": {"k": None}}]}
    GOOD = {"result": {"id": "a", "more": 1, "rows": [{"n": 1, "m": 2}]},
            "requests": [{"method": "POST", "path": "/x", "query": [["a", "1"]], "json": {"k": None}, "accept": "y"}]}

    def judged(self, out=None, request=None, case=None):
        good = json.loads(json.dumps(self.GOOD))
        good.update(out or {})
        good["requests"][0].update(request or {})
        return suite.judge({**self.CASE, **(case or {})}, good)

    def test_results_and_requests(self):
        self.assertIsNone(self.judged())
        for out in ({"result": {"id": "b", "rows": [{"n": 1}]}}, {"result": {"id": "a"}}, {"result": None},
                    {"result": {"id": "a", "rows": [{"n": 1}, {"n": 1}]}}, {"result": {"id": "a", "rows": [{"n": True}]}},
                    {"error": {"type": "ApiError", "message": ""}}, {"requests": []},
                    {"requests": self.GOOD["requests"] * 2}):
            broken = {**self.GOOD, **out}
            self.assertIsNotNone(suite.judge(self.CASE, broken), out)
        for request in ({"method": "PUT"}, {"path": "/y"}, {"query": []}, {"query": [["a", "2"]]}, {"json": {}},
                        {"json": {"k": None, "extra": 1}}, {"body_b64": "eA=="}):
            self.assertIsNotNone(self.judged(request=request), request)

    def test_errors(self):
        case = {"error": {"type": "ConflictError", "status": 409, "code": "c", "extra": {"a": 1}, "never": "$token"}}
        error = {"type": "ConflictError", "status": 409, "code": "c", "message": "m", "extra": {"a": 1}}
        self.assertIsNone(suite.judge(case, {"error": error, "requests": []}))
        for change in ({"type": "ApiError"}, {"status": 400}, {"code": "d"}, {"extra": {}}, {"extra": {"a": 1, "b": 2}},
                       {"text": "x " + mock_server.TOKEN}):
            self.assertIsNotNone(suite.judge(case, {"error": {**error, **change}, "requests": []}), change)
        self.assertIsNotNone(suite.judge(case, {"result": {}, "requests": []}))

    def test_commands(self):
        case = {"cli": {"argv": ["x"], "exit": 0, "json": {"a": 1}}, "requests": []}
        good = {"exit": 0, "json": {"a": 1}, "stderr": "", "requests": []}
        self.assertIsNone(suite.judge_cli(case, good))
        for change in ({"exit": 1}, {"json": {"a": 2}}, {"json": None}, {"requests": self.GOOD["requests"]}):
            self.assertIsNotNone(suite.judge_cli(case, {**good, **change}), change)
        case = {"cli": {"mcp": "t", "arguments": {}, "rpc_error": -32602}}
        self.assertIsNone(suite.judge_cli(case, {"rpc_error": -32602, "requests": []}))
        self.assertIsNotNone(suite.judge_cli(case, {"result": {}, "requests": []}))


class Schema:
    """Whether a value is what a schema of the OpenAPI document says: the keywords that document uses."""

    def __init__(self, doc):
        self.doc = doc

    def follow(self, s):
        while "$ref" in s:
            cur = self.doc
            for part in s["$ref"][2:].split("/"):
                cur = cur[part]
            s = cur
        return s

    def wrong(self, s, v, at="$"):
        s = self.follow(s)
        for sub in s.get("allOf", []):
            why = self.wrong(sub, v, at)
            if why:
                return why
        if "oneOf" in s and sum(self.wrong(x, v, at) is None for x in s["oneOf"]) != 1:
            return f"{at}: {v!r} is not exactly one of oneOf"
        if "const" in s and v != s["const"] or "enum" in s and v not in s["enum"]:
            return f"{at}: {v!r}"
        kinds = s.get("type", [])
        kinds = [kinds] if isinstance(kinds, str) else kinds
        number = isinstance(v, (int, float)) and not isinstance(v, bool)
        is_a = {"string": isinstance(v, str), "integer": number and v == int(v), "number": number, "null": v is None,
                "boolean": isinstance(v, bool), "array": isinstance(v, list), "object": isinstance(v, dict)}
        if kinds and not any(is_a[k] for k in kinds):
            return f"{at}: {v!r} is not {kinds}"
        if number and not s.get("minimum", v) <= v <= s.get("maximum", v):
            return f"{at}: {v!r} is out of range"
        if isinstance(v, str) and ("pattern" in s and not re.search(s["pattern"], v)
                                   or not s.get("minLength", 0) <= len(v) <= s.get("maxLength", len(v))):
            return f"{at}: {v!r} does not match"
        if isinstance(v, list):
            if not s.get("minItems", 0) <= len(v) <= s.get("maxItems", len(v)):
                return f"{at}: {len(v)} items"
            return next((w for w in (self.wrong(s.get("items", {}), x, f"{at}[{i}]") for i, x in enumerate(v)) if w), None)
        if isinstance(v, dict):
            missing = [k for k in s.get("required", []) if k not in v]
            if missing or len(v) < s.get("minProperties", 0):
                return f"{at}: lacks {missing}"
            for k, x in v.items():
                sub = s.get("properties", {}).get(k, s.get("additionalProperties", True))
                if sub is False:
                    return f"{at}.{k}: not in the schema"
                why = None if sub is True else self.wrong(sub, x, f"{at}.{k}")
                if why:
                    return why
        return None


@unittest.skipIf(yaml is None, "python3-yaml not installed")
class Contract(unittest.TestCase):
    """What the mock answers and what the SDK sends are both the API's: a suite around a wrong mock proves nothing."""

    def test_every_request_and_answer_of_the_suite(self):
        with open(os.path.join(REPO, "api", "openapi.yaml"), encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        schema = Schema(doc)
        routes = [(re.compile(re.sub(r"\\\{[^}]*\\\}", "[^/]+", re.escape(p)) + "$"), p) for p in doc["paths"]]
        server, url = mock_server.start()
        try:
            r = subprocess.run([sys.executable, os.path.join(SDK, "conformance", "run_python.py"), "--mode", "sync",
                                "--url", url], capture_output=True, text=True, check=True,
                               env={**os.environ, "HSBX_TOKEN": mock_server.TOKEN})
        finally:
            server.shutdown()
            server.server_close()
        used = set()
        # These are there to be wrong: a daemon that misbehaves, or a request the daemon itself should refuse.
        odd = re.compile(r"/v1/sandboxes/(" + "|".join(map(re.escape, mock_server.FAULTS)) + "|leaky|slow|cut-short|a%2F.*)$")
        for line in r.stdout.splitlines():
            case = json.loads(line)
            for q in case["requests"]:
                if odd.match(q["path"]):
                    continue
                at = f"{case['name']}: {q['method']} {q['path']}"
                # A fixed path wins over one with parameters (`/count` over `/{id}`).
                path = min((p for rx, p in routes if rx.match(q["path"])), key=lambda p: p.count("{"))
                item = doc["paths"][path]
                op = item[q["method"].lower()]
                used.add(op["operationId"])
                params = {p["name"]: p for p in map(schema.follow, item.get("parameters", []) + op.get("parameters", []))
                          if p["in"] == "query"}
                for k, v in q["query"]:
                    self.assertIn(k, params, at)
                    kind = schema.follow(params[k]["schema"]).get("type")
                    typed = int(v) if kind == "integer" else {"true": True, "false": False}[v] if kind == "boolean" \
                        else [v] if kind == "array" else v
                    self.assertIsNone(schema.wrong(params[k]["schema"], typed), at)
                self.assertEqual({p for p in params if params[p].get("required")} - {k for k, _ in q["query"]}, set(), at)
                content = op.get("requestBody", {}).get("content", {})
                if "json" in q:
                    self.assertIsNone(schema.wrong(content["application/json"]["schema"], q["json"]), at)
                elif content:
                    self.assertIn(q["content_type"] or "application/json", content, at)
                answer = schema.follow(op["responses"].get(str(q["status"]), {"content": None}))
                self.assertIsNotNone(answer.get("content"), f"{at}: {q['status']} is not in the API")
                if "answer" in q:
                    why = schema.wrong(answer["content"]["application/json"]["schema"], q["answer"])
                    self.assertIsNone(why, at)
                for e in q.get("events", []):
                    media = next(iter(answer["content"].values()))
                    if e["type"] != "later-addition":
                        self.assertIsNone(schema.wrong(media.get("x-event-schema") or media["schema"], e), at)
        # The WebSocket exec is the one operation no SDK has.
        self.assertEqual({op["operationId"] for i in doc["paths"].values() for m, op in i.items() if m != "parameters"}
                         - used, {"execInSandboxWebSocket"})


class Python(unittest.TestCase):
    def setUp(self):
        clean = {k: v for k, v in os.environ.items() if not k.startswith("HSBX_")}
        patch = mock.patch.dict(os.environ, clean, clear=True)
        patch.start()
        self.addCleanup(patch.stop)

    def test_the_two_clients_are_the_same(self):
        sync, other = importlib.import_module("home_sandbox.client"), importlib.import_module("home_sandbox.async_client")
        pairs = [(c, getattr(other, "Async" + n)) for n, c in vars(sync).items()
                 if inspect.isclass(c) and c.__module__ == sync.__name__]
        self.assertGreaterEqual(len(pairs), 9)
        streams = {"exec_stream", "watch", "output", "attach", "sandbox"}
        for a, b in pairs:
            public = [n for n in vars(a) if not n.startswith("_")]
            self.assertEqual(public, [n for n in vars(b) if not n.startswith("_")], a)
            for n in public + ["__init__"]:
                f, g = getattr(a, n), getattr(b, n)
                if not inspect.isfunction(f):
                    continue
                flat = str(inspect.signature(g)).replace("Async", "")
                self.assertEqual(str(inspect.signature(f)), flat, f"{a.__name__}.{n}")
                self.assertEqual(inspect.iscoroutinefunction(g), n not in streams | {"__init__"}, f"{b.__name__}.{n}")

    def test_where_the_token_comes_from(self):
        def token(**kw):
            return hs.HomeSandboxClient(**kw)._cfg.headers(_requests.health(None))["Authorization"]

        with tempfile.TemporaryDirectory() as d:
            for name in "ab":
                with open(os.path.join(d, name), "w", newline="") as f:
                    f.write(f"from-{name}\r\n")
            a, b = os.path.join(d, "a"), os.path.join(d, "b")
            with self.assertRaisesRegex(ValueError, "no API token"):
                token()
            os.environ["HSBX_TOKEN_FILE"] = b
            self.assertEqual(token(), "Bearer from-b")
            self.assertEqual(token(token_file=a), "Bearer from-a")
            os.environ["HSBX_TOKEN"] = "from-env"
            self.assertEqual(token(token_file=a), "Bearer from-env")
            self.assertEqual(token(token="given"), "Bearer given")
        for bad in ("", "two words", f"{TOKEN}\r\nX-Other: 1", "t\u00f6ken"):
            with self.assertRaises(ValueError) as e:
                token(token=bad)
            self.assertTrue(not bad or bad[:5] not in str(e.exception))

    def test_base_urls(self):
        def url(u=None):
            return hs.HomeSandboxClient(u, TOKEN).base_url

        self.assertEqual(url(), "http://127.0.0.1:7420")
        os.environ["HSBX_URL"] = "http://h:1/"
        self.assertEqual((url(), url("https://x/api//")), ("http://h:1", "https://x/api"))
        self.assertEqual(hs.HomeSandboxClient("http://[::1]:7420", TOKEN)._cfg.host_header, "[::1]:7420")
        for bad in ("", "ftp://h", "h:7420", "http://u:p@h", "http://h?x=1", "http://h#x", "http://h/a b", "http://h:x",
                    "http://", "http://h\r\nX: 1"):
            with self.assertRaises(ValueError, msg=bad):
                url(bad)

    def test_the_token_shows_up_nowhere(self):
        for cls in (hs.HomeSandboxClient, hs.AsyncHomeSandboxClient):
            c = cls("http://127.0.0.1:1", TOKEN)
            sb = c.attach("work")
            shown = [f(x) for f in (repr, str) for x in (c, sb, c._cfg, vars(c._cfg), _requests.health(None))]
            self.assertNotIn(TOKEN, " ".join(shown))
            self.assertIn("<redacted>", repr(c))

    def test_streams_cut_anywhere(self):
        text = ('\ufeff: hello\n\nevent: a\ndata: {"v":\ndata: "é€😀"}\n\n: keepalive\r\n\r\nid: 7\r\nretry: 5\r\n'
                'event: b\r\ndata:{"type":"own"}\r\n\r\nevent: gone\n\ndata: {"n":1}\r\rdata: {"cut":true}\n').encode()
        lines = '{"a":"é😀"}\r\n\n  {"b":1}\n{"cut":'.encode()
        for size in (1, 2, 3, 5, 1000):
            sse, nd = _transport.SseDecoder(), _transport.NdjsonDecoder()
            got = [e for i in range(0, len(text), size) for e in sse.feed(text[i:i + size])]
            self.assertEqual(got, [{"v": "é€😀", "type": "a"}, {"type": "own"}, {"n": 1}])
            got = [e for i in range(0, len(lines), size) for e in nd.feed(lines[i:i + size])]
            self.assertEqual(got, [{"a": "é😀"}, {"b": 1}])
        for decoder, bad in ((_transport.SseDecoder(), b"data: [1]\n\n"), (_transport.NdjsonDecoder(), b"nope\n")):
            with self.assertRaises(hs.ProtocolError):
                list(decoder.feed(bad))
        with mock.patch.object(_transport, "MAX_LINE", 10):
            for decoder in (_transport.SseDecoder(), _transport.NdjsonDecoder()):
                with self.assertRaises(hs.ProtocolError):
                    list(decoder.feed(b"data: 123456"))

    def both(self, use, answer, **options):
        """`use(client)` for each client, against a server that sends `answer` to every connection."""
        for cls in (hs.HomeSandboxClient, hs.AsyncHomeSandboxClient):
            with socket.create_server(("127.0.0.1", 0)) as s:
                def serve():
                    with contextlib.suppress(OSError):
                        while True:
                            c, _ = s.accept()
                            with c:
                                c.settimeout(5)
                                c.recv(65536)
                                c.sendall(answer)
                                c.shutdown(socket.SHUT_WR)
                                if not options.get("hang_up"):
                                    while c.recv(65536):
                                        pass

                t = threading.Thread(target=serve, daemon=True)
                t.start()

                async def go():
                    r = use(cls(f"http://127.0.0.1:{s.getsockname()[1]}", TOKEN, timeout_s=5,
                                **options.get("client", {})))
                    return await r if inspect.isawaitable(r) else r

                with self.subTest(cls.__name__):
                    yield lambda: asyncio.run(go())
                with contextlib.suppress(OSError):
                    s.shutdown(socket.SHUT_RDWR)

    def test_answers_that_are_not_http(self):
        ok = b"HTTP/1.1 200 OK\r\n"
        for answer, kind in ((b"SSH-2.0-x\r\n", hs.ProtocolError), (b"", hs.ConnectionError),
                             (ok + b"Transfer-Encoding: chunked\r\n\r\nzz\r\n", (hs.ProtocolError, hs.ConnectionError)),
                             (ok + b"Transfer-Encoding: chunked\r\n\r\n5\r\n{}", hs.ConnectionError),
                             (ok + b"Content-Length: 2\r\n\r\n[]", hs.ProtocolError)):
            for go in self.both(lambda c: c.health(), answer):
                with self.assertRaises(kind, msg=answer):
                    go()

    def test_answers_with_no_length_an_interim_one_and_trailers(self):
        for answer in (b"HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}", b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"
                       b"Content-Length: 11\r\n\r\n{\"ok\":true}", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                       b"6;x=1\r\n{\"ok\":\r\n5\r\ntrue}\r\n0\r\nT: v\r\n\r\n"):
            for go in self.both(lambda c: c.health(), answer):
                self.assertEqual(go(), {"ok": True})

    def test_a_refusal_before_the_whole_body_was_sent_is_the_error(self):
        body = b'{"error":{"code":"payload_too_large","message":"m"}}'
        answer = b"HTTP/1.1 413 X\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body)
        for go in self.both(lambda c: c.attach("work").files.write("f", b"x" * (8 << 20)), answer):
            with self.assertRaises(hs.PayloadTooLargeError):
                go()

    REFUSALS = ((413, "payload_too_large", hs.PayloadTooLargeError), (404, "not_found", hs.NotFoundError),
                (409, "wrong_state", hs.ConflictError), (429, "too_many", hs.RateLimitError))

    def refused_unread(self, *clients, tls=None, client_tls=None, tries=5):
        """Uploads to a server that answers and closes, the body unread, as the daemon does: that resets the connection
        while the client still sends."""
        for status, code, kind in self.REFUSALS:
            body = b'{"error":{"code":"%s","message":"m"}}' % code.encode()
            answer = b"HTTP/1.1 %d X\r\nContent-Length: %d\r\n\r\n%s" % (status, len(body), body)
            with socket.create_server(("127.0.0.1", 0)) as s:
                def serve():
                    while True:
                        try:
                            c, _ = s.accept()
                        except OSError:
                            return
                        with contextlib.suppress(OSError), c:
                            c.settimeout(10)
                            # Else the answer waits for the TLS session tickets' ACK, and close() drops it unsent.
                            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                            with tls.wrap_socket(c, server_side=True) if tls else c as c:
                                c.recv(4096)
                                c.sendall(answer)

                threading.Thread(target=serve, daemon=True).start()
                url = f"{'https' if tls else 'http'}://127.0.0.1:{s.getsockname()[1]}"
                for cls in clients:
                    files = cls(url, TOKEN, timeout_s=10, ssl_context=client_tls).attach("work").files

                    async def go(data):
                        r = files.write("f", data)
                        return await r if inspect.isawaitable(r) else r

                    for mib in (2, 17) if status == 413 else (2,):
                        data = b"x" * (mib << 20)
                        for n in range(tries):
                            with self.subTest(cls=cls.__name__, status=status, mib=mib, n=n):
                                with self.assertRaises(kind) as e:
                                    asyncio.run(go(data))
                                self.assertEqual((e.exception.status, e.exception.code), (status, code))
                with contextlib.suppress(OSError):
                    s.shutdown(socket.SHUT_RDWR)

    def test_a_refusal_that_leaves_the_body_unread_is_the_error(self):
        self.refused_unread(hs.HomeSandboxClient, hs.AsyncHomeSandboxClient)

    @unittest.skipUnless(shutil.which("openssl"), "no openssl to make a certificate")
    def test_a_refusal_that_leaves_the_body_unread_is_the_error_over_tls(self):
        with tempfile.TemporaryDirectory() as d:
            key, cert = os.path.join(d, "key"), os.path.join(d, "cert")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj",
                            "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", key, "-out", cert],
                           check=True, capture_output=True)
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.load_cert_chain(cert, key)
            # Not the blocking client: see Transport.open.
            self.refused_unread(hs.AsyncHomeSandboxClient, tls=server,
                                client_tls=ssl.create_default_context(cafile=cert))
            # The certificate is checked.
            with socket.create_server(("127.0.0.1", 0)) as s:
                def serve():
                    for _ in range(2):
                        with contextlib.suppress(OSError), server.wrap_socket(s.accept()[0], server_side=True) as c:
                            c.recv(1)

                threading.Thread(target=serve, daemon=True).start()
                url = f"https://127.0.0.1:{s.getsockname()[1]}"
                with self.assertRaisesRegex(hs.ConnectionError, "(?i)certificate"):
                    hs.HomeSandboxClient(url, TOKEN).health()
                with self.assertRaisesRegex(hs.ConnectionError, "(?i)certificate"):
                    asyncio.run(hs.AsyncHomeSandboxClient(url, TOKEN).health())

    def test_a_tls_context_means_nothing_to_an_http_url(self):
        answer = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}"
        for go in self.both(lambda c: c.health(), answer, client={"ssl_context": ssl.create_default_context()}):
            self.assertEqual(go(), {"ok": True})

    def test_a_task_may_close_the_stream_another_waits_on(self):
        with socket.create_server(("127.0.0.1", 0)) as s:
            s.settimeout(10)

            async def go():
                sb = hs.AsyncHomeSandboxClient(f"http://127.0.0.1:{s.getsockname()[1]}", TOKEN, timeout_s=None).attach("w")
                events = sb.exec_stream(["x"])
                waiting = asyncio.ensure_future(events.__anext__())
                c, _ = await asyncio.to_thread(s.accept)
                with c:
                    c.settimeout(10)
                    await asyncio.to_thread(c.recv, 65536)
                    c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                    while events._resp is None or not events._resp._conn._busy:
                        await asyncio.sleep(0.001)
                    await events.aclose()
                    with self.assertRaises(hs.ConnectionError):
                        await asyncio.wait_for(waiting, 10)
                    self.assertEqual(events._resp._conn._sock.fileno(), -1)
                    self.assertEqual(await asyncio.to_thread(c.recv, 1), b"")

            limited(go())

    def test_an_address_needs_no_thread_of_the_default_executor(self):
        answer = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}"

        async def busy(client):
            free, held = threading.Event(), threading.Event()
            loop = asyncio.get_running_loop()
            loop.set_default_executor(concurrent.futures.ThreadPoolExecutor(1))
            holder = loop.run_in_executor(None, lambda: (held.set(), free.wait(30)))
            try:
                while not held.is_set():
                    await asyncio.sleep(0.001)
                return await client.health()
            finally:
                free.set()
                await holder

        for go in self.both(lambda c: busy(c) if isinstance(c, hs.AsyncHomeSandboxClient) else c.health(), answer,
                            client={"connect_timeout_s": 2}):
            self.assertEqual(go(), {"ok": True})

    def test_a_name_is_looked_up(self):
        answer = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}"
        for go in self.both(lambda c: type(c)(c.base_url.replace("127.0.0.1", "localhost"), TOKEN).health(), answer):
            self.assertEqual(go(), {"ok": True})

    def test_a_second_reader_of_a_stream_is_refused_and_harms_nobody(self):
        frame = b'{"type":"stdout","b64":"eA=="}\n'
        ok = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}"
        with socket.create_server(("127.0.0.1", 0)) as s:
            s.settimeout(10)

            async def accept():
                c, _ = await asyncio.to_thread(s.accept)
                c.settimeout(10)
                await asyncio.to_thread(c.recv, 65536)
                return c

            async def go():
                url = f"http://127.0.0.1:{s.getsockname()[1]}"
                events = hs.AsyncHomeSandboxClient(url, TOKEN, timeout_s=10).attach("w").exec_stream(["x"])
                first = asyncio.ensure_future(events.__anext__())
                with await accept() as c:
                    # While the stream opens: no second request either.
                    with self.assertRaisesRegex(RuntimeError, "another task"):
                        await asyncio.wait_for(events.__anext__(), 5)
                    c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                    while events._resp is None or not events._resp._conn._busy:
                        await asyncio.sleep(0.001)
                    for read in (events.__anext__, lambda: events._resp._conn.some(1)):
                        with self.assertRaisesRegex(RuntimeError, "another task"):
                            await asyncio.wait_for(read(), 5)
                    # The first reader still waits and gets its event.
                    self.assertFalse(first.done())
                    c.sendall(frame)
                    self.assertEqual((await asyncio.wait_for(first, 10)).data, b"x")
                    # Nor is a socket closed that the event loop still watches: the next one has its number.
                    first = asyncio.ensure_future(events.__anext__())
                    while not events._resp._conn._busy:
                        await asyncio.sleep(0.001)
                    with self.assertRaises(RuntimeError):
                        await asyncio.wait_for(events.__anext__(), 5)
                    first.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await first
                    self.assertEqual(events._resp._conn._sock.fileno(), -1)
                    for _ in range(3):
                        other = asyncio.ensure_future(hs.AsyncHomeSandboxClient(url, TOKEN, timeout_s=10).health())
                        with await accept() as d:
                            d.sendall(ok)
                            self.assertEqual(await other, {"ok": True})
                    with self.assertRaises(StopAsyncIteration):
                        await events.__anext__()

            limited(go())

    def test_closing_a_stream_stops_its_opening(self):
        with socket.create_server(("127.0.0.1", 0)) as s:
            s.settimeout(10)

            async def go(url, step):
                loop = asyncio.get_running_loop()
                looked_up, real = asyncio.Event(), loop.getaddrinfo

                async def stuck(host, *args, **kw):
                    if not host.endswith(".invalid"):
                        return await real(host, *args, **kw)
                    looked_up.set()
                    await asyncio.Event().wait()

                async def asked():
                    c, _ = await asyncio.to_thread(s.accept)
                    c.settimeout(10)
                    self.assertNotEqual(await asyncio.to_thread(c.recv, 65536), b"")
                    return c

                client = hs.AsyncHomeSandboxClient(url, TOKEN, connect_timeout_s=30, timeout_s=30)
                with mock.patch.object(loop, "getaddrinfo", stuck):
                    events = client.attach("w").exec_stream(["x"])
                    waiting = asyncio.ensure_future(events.__anext__())
                    c = await asyncio.wait_for(looked_up.wait() if step == "lookup" else asked(), 10)
                    await asyncio.wait_for(events.aclose(), 5)
                    with self.assertRaisesRegex(hs.ConnectionError, "the stream was closed"):
                        await asyncio.wait_for(waiting, 5)
                    self.assertEqual(asyncio.all_tasks(), {asyncio.current_task()})
                    with self.assertRaises(StopAsyncIteration):
                        await events.__anext__()
                if step != "lookup":
                    with c:
                        self.assertEqual(await asyncio.to_thread(c.recv, 1), b"")

            here = f"127.0.0.1:{s.getsockname()[1]}"
            for step, url in (("lookup", "http://sandbox.invalid"), ("handshake", f"https://{here}"),
                              ("answer", f"http://{here}")):
                with self.subTest(step):
                    limited(go(url, step))

    def test_a_stream_cancelled_again_and_again_still_closes(self):
        """The caller is cancelled at every step of the loop, as anyio does it, and the opening drops cancellations, as
        wait_for() may before Python 3.12: more of them than there are calls of aclose() here. Then its answer comes, or
        it goes on."""
        class Answer:
            closed = False

            def close(self):
                self.closed = True

        for came in (True, False):
            answer = Answer()

            async def go():
                started = asyncio.Event()

                async def opening(_request):
                    started.set()
                    for _ in range(4):
                        with contextlib.suppress(asyncio.CancelledError):
                            await asyncio.sleep(60)
                    if not came:
                        await asyncio.sleep(60)
                    return answer

                async def use():
                    async with events:
                        await events.__anext__()

                events = hs.AsyncHomeSandboxClient("http://127.0.0.1:1", TOKEN).attach("w").exec_stream(["x"])
                with mock.patch.object(events._http, "open", opening):
                    task = asyncio.ensure_future(use())
                    await started.wait()
                    while not task.done():
                        task.cancel()
                        await asyncio.sleep(0)
                self.assertTrue(task.cancelled())
                # Nobody waits for it any more, and it ends all the same.
                while len(asyncio.all_tasks()) > 1:
                    await asyncio.sleep(0.01)
                self.assertEqual((events._opening.done(), answer.closed), (True, came))

            with self.subTest(came=came):
                limited(go(), 10)

    def test_leaving_a_stream_closes_its_connection(self):
        frame = b'{"type":"stdout","b64":"eA=="}\n'
        with socket.create_server(("127.0.0.1", 0)) as s:
            for cls in (hs.HomeSandboxClient, hs.AsyncHomeSandboxClient):
                sb = cls(f"http://127.0.0.1:{s.getsockname()[1]}", TOKEN).attach("work")
                gone = threading.Event()

                def serve():
                    c, _ = s.accept()
                    with c:
                        c.settimeout(10)
                        c.recv(65536)
                        c.sendall(b"HTTP/1.1 200 OK\r\n\r\n" + frame)
                        with contextlib.suppress(ConnectionResetError):
                            c.recv(1)
                        gone.set()

                t = threading.Thread(target=serve, daemon=True)
                t.start()

                async def go():
                    if cls is hs.HomeSandboxClient:
                        with sb.exec_stream(["x"]) as events:
                            self.assertEqual(next(events).data, b"x")
                    else:
                        async with sb.exec_stream(["x"]) as events:
                            self.assertEqual((await events.__anext__()).data, b"x")

                asyncio.run(go())
                self.assertTrue(gone.wait(10), cls)
                t.join(10)

    def test_file_modes(self):
        self.assertEqual([_requests._mode(m) for m in (0o644, "755", None, 0)], ["644", "755", None, "0"])

    def test_a_star_import_leaves_the_built_in_errors_alone(self):
        self.assertNotIn("TimeoutError", hs.__all__)
        self.assertNotIn("ConnectionError", hs.__all__)
        self.assertEqual([n for n in hs.__all__ if not hasattr(hs, n)], [])

    def test_versions_agree(self):
        with open(os.path.join(SDK, "python", "pyproject.toml"), encoding="utf-8") as f:
            py = re.search(r'(?m)^version = "([^"]+)"$', f.read()).group(1)
        with open(os.path.join(SDK, "typescript", "package.json"), encoding="utf-8") as f:
            package = json.load(f)
        with open(os.path.join(SDK, "typescript", "src", "transport.ts"), encoding="utf-8") as f:
            ts = re.search(r'VERSION = "([^"]+)"', f.read()).group(1)
        # The daemon's, whose API they were made for.
        with open(os.path.join(REPO, "orchestrator", "Cargo.toml"), encoding="utf-8") as f:
            daemon = re.search(r'(?m)^version = "([^"]+)"$', f.read()).group(1)
        self.assertEqual({py, package["version"], ts, hs.__version__, daemon}, {"1.1.0"})
        self.assertEqual(package["dependencies"], {})


class Cases(unittest.TestCase):
    def test_every_method_of_the_sdk_has_a_case(self):
        calls = {c["call"] for c in suite.load_cases()}
        client = importlib.import_module("home_sandbox.client")
        spaces = {"client": client.HomeSandboxClient, "client.sandboxes": client.Sandboxes, "client.bases": client.Bases,
                  "client.warm_bases": client.WarmBases, "client.tokens": client.Tokens, "sb": client.Sandbox,
                  "sb.files": client.Files, "sb.processes": client.Processes}
        want = {f"{space}.{n}" for space, cls in spaces.items() for n, f in vars(cls).items()
                if inspect.isfunction(f) and not n.startswith("_")}
        # What a case reaches by its short form on a handle (or the other way round), and what every case goes through.
        want -= {"client.attach", "client.sandboxes.kill", "sb.info", "sb.wait_running", "sb.stop"}
        self.assertEqual(want - calls, set())
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertRaises(SystemExit, suite.main, ["--adapters", ""])


if __name__ == "__main__":
    unittest.main()
