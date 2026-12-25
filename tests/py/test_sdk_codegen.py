"""scripts/generate-sdks.py: the SDKs' wire types are those of the OpenAPI document."""
import copy
import os
import re
import subprocess
import sys
import tempfile
import types
import typing
import unittest

from helpers import REPO, load

try:
    import yaml
except ImportError:  # CI and the build boxes install python3-yaml
    yaml = None

SCRIPT = os.path.join(REPO, "scripts", "generate-sdks.py")
OPENAPI = os.path.join(REPO, "api", "openapi.yaml")
PY_SRC = os.path.join(REPO, "sdk", "python", "src")
TS_SRC = os.path.join(REPO, "sdk", "typescript", "src")


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def module(source, name="generated_under_test"):
    m = types.ModuleType(name)
    sys.modules[name] = m  # TypedDict looks its string annotations up there
    exec(compile(source, name, "exec"), m.__dict__)
    return m


def fields(cls):
    """{key: (type as written, required)} of a TypedDict."""
    return {k: (getattr(t, "__forward_arg__", t), k in cls.__required_keys__) for k, t in cls.__annotations__.items()}


def ts_types(source):
    """{name: declaration without comments} of a TypeScript module's exported types."""
    source = re.sub(r"/\*\*.*?\*/\s*", "", source, flags=re.S)
    found = re.finditer(r"^export (?:interface (\w+)[^\n]*\{\n.*?^\}|type (\w+) =.*?;)$", source, re.M | re.S)
    return {m.group(1) or m.group(2): " ".join(m.group(0).split()) for m in found}


@unittest.skipIf(yaml is None, "python3-yaml not installed")
class Codegen(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gen = load("scripts/generate-sdks.py", "generate_sdks")
        cls.py, cls.ts = cls.gen.generate(read(OPENAPI))

    def run_script(self, *args):
        return subprocess.run([sys.executable, SCRIPT, *args], capture_output=True, text=True, encoding="utf-8")

    def small(self, schemas, paths=None):
        doc = {"openapi": "3.1.0", "info": {"version": "1"}, "paths": paths or {}, "components": {"schemas": schemas}}
        return self.gen.generate(yaml.safe_dump(doc))

    # -- the files in the tree

    def test_the_tree_is_up_to_date(self):
        r = self.run_script("--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_check_finds_a_change_and_a_missing_file_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            py, ts = os.path.join(d, "g.py"), os.path.join(d, "g.ts")
            args = ("--py-out", py, "--ts-out", ts)
            r = self.run_script(*args, "--check")
            self.assertEqual((r.returncode, os.listdir(d)), (1, []))
            self.assertEqual(self.run_script(*args).returncode, 0)
            self.assertEqual(self.run_script(*args, "--check").returncode, 0)
            self.assertEqual((read(py), read(ts)), (self.py, self.ts))
            changed = self.py.replace("    state: SandboxState\n", "    state: str\n", 1)
            with open(py, "w", encoding="utf-8") as f:
                f.write(changed)
            r = self.run_script(*args, "--check")
            self.assertEqual(r.returncode, 1)
            self.assertIn("+    state: SandboxState", r.stdout)
            self.assertEqual(read(py), changed)
            with open(py, "wb") as f:  # the same text with other line ends is another file
                f.write(self.py.replace("\n", "\r\n").encode())
            self.assertEqual(self.run_script(*args, "--check").returncode, 1)

    def test_a_document_that_cannot_be_mapped_is_exit_2(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.yaml")
            for text in ("openapi: 3.0.0", "a: [", "openapi: 3.1.0\ncomponents: {schemas: {A: {type: strin}}}"):
                with open(p, "w", encoding="utf-8") as f:
                    f.write(text)
                r = self.run_script("--openapi", p, "--check")
                self.assertEqual((r.returncode, r.stdout), (2, ""), text)
                self.assertNotIn("Traceback", r.stderr)

    # -- the whole document

    def test_output_is_deterministic_and_clean(self):
        got = (self.py, self.ts)
        self.assertEqual(self.gen.generate(read(OPENAPI)), got)
        # The order of schemas and paths in the document does not matter.
        doc = yaml.safe_load(read(OPENAPI))
        for section in (doc["paths"], doc["components"]["schemas"]):
            items = list(section.items())[::-1]
            section.clear()
            section.update(items)
        self.assertEqual(self.gen.generate(yaml.safe_dump(doc, sort_keys=False)), got)
        for text in got:
            self.assertTrue(text.endswith("\n") and not text.endswith("\n\n"))
            self.assertNotRegex(text, r"[ \t]\n|\r|\t")

    def test_every_schema_and_operation_is_there(self):
        doc, m = yaml.safe_load(read(OPENAPI)), module(self.py)
        ops = {op["operationId"]: (method.upper(), p, op.get("x-required-scope"))
               for p, item in doc["paths"].items() for method, op in item.items() if method != "parameters"}
        self.assertEqual({k: (o["method"], o["path"], o["required_scope"]) for k, o in m.OPERATIONS.items()}, ops)
        self.assertEqual(list(m.OPERATIONS), sorted(ops))
        self.assertNotIn(None, {scope for _, _, scope in ops.values()})
        self.assertEqual((m.OPENAPI_VERSION, m.API_VERSION), (doc["openapi"], doc["info"]["version"]))
        declared = ts_types(self.ts)
        for name, schema in doc["components"]["schemas"].items():
            self.assertIn(name, declared)
            got = getattr(m, name)
            if "properties" in schema:
                want = {k: k in schema.get("required", []) for k in schema["properties"]}
                self.assertEqual({k: req for k, (_, req) in fields(got).items()}, want, name)
                # Every annotation means something: names resolve, unions evaluate on this Python.
                self.assertEqual(set(typing.get_type_hints(got)), set(want), name)
            elif "enum" in schema:
                self.assertEqual(typing.get_args(got), tuple(schema["enum"]), name)
        for oid in ops:
            self.assertRegex(self.ts, rf"(?m)^  {oid}: \{{$")

    def test_nothing_needs_more_than_type_stripping_or_python_3_10(self):
        self.assertNotRegex(self.ts, r"(?m)^\s*(export )?(declare )?(const )?(enum|namespace|module) ")
        self.assertNotRegex(self.py, r"\b(NotRequired|Required\[|Self|TypeAliasType|StrEnum)")

    # -- what the SDKs export

    def test_the_sdks_hand_on_the_generated_types(self):
        sys.path.insert(0, PY_SRC)
        try:
            from home_sandbox import _generated, types as sdk
        finally:
            sys.path.remove(PY_SRC)
        source, ts = read(os.path.join(PY_SRC, "home_sandbox", "types.py")), read(os.path.join(TS_SRC, "types.ts"))
        exported = set(re.findall(r"(?m)^  (\w+)(?: as \w+)?,$", ts.split('} from "./generated.ts";')[0]))
        # The plain name is the class with the decoded `data`; the wire type has another one.
        own = {"ProcessOutputEvent": "ProcessOutputEventDict"}
        for name in yaml.safe_load(read(OPENAPI))["components"]["schemas"]:
            here = own.get(name, name)
            if hasattr(sdk, here):
                self.assertIs(getattr(sdk, here), getattr(_generated, name), name)
                self.assertNotRegex(source, rf"(?m)^class {here}\b")
                self.assertIn(name, exported)
            self.assertNotRegex(ts, rf"(?m)^export interface {name}\b")

    # -- the mapping, piece by piece

    def test_mapping(self):
        py, ts = self.small({
            "Name": {"type": "string", "pattern": "^x$"},
            "Mode": {"type": "string", "enum": ["a", "b"]},
            "MaybeMode": {"enum": ["a", None]},
            "Tags": {"type": "object", "additionalProperties": {"type": ["integer", "null"]}},
            "Zed": {"$ref": "#/components/schemas/Thing"},
            "Thing": {
                "type": "object", "required": ["id", "from", "kind"],
                "properties": {
                    "id": {"$ref": "#/components/schemas/Name"},
                    "from": {"type": "string"},
                    "kind": {"const": "thing"},
                    "yes": {"type": "boolean", "const": True},
                    "n": {"type": ["integer", "null"]},
                    "many": {"type": "array", "items": {"oneOf": [{"type": "string"}, {"type": "number"}]}},
                    "maybe_many": {"type": ["array", "null"], "items": {"$ref": "#/components/schemas/Mode"}},
                    "any": {"description": "anything"},
                    "free": {"type": "object"},
                    "inner": {"type": "object", "properties": {"x": {"type": "integer"}}},
                    "either": {"oneOf": [{"type": "object", "properties": {"a": {"type": "string"}}},
                                         {"type": "object", "properties": {"b": {"type": "string"}}}]},
                    "wrapped": {"description": "d", "allOf": [{"$ref": "#/components/schemas/Mode"}]},
                    "deep": {"$ref": "#/components/schemas/Other/properties/n"},
                    "two-words": {"type": "string"},
                    "password": {"type": "string"},
                }},
            "Other": {"type": "object", "properties": {"n": {"type": "integer"}}},
            "Both": {"allOf": [{"$ref": "#/components/schemas/Other"},
                               {"type": "object", "required": ["m"], "properties": {"m": {"type": "string"}}}]},
        })
        m = module(py)
        got = {k: t for k, (t, _) in fields(m.Thing).items()}
        self.assertEqual(got, {
            "id": "Name", "from": "str", "kind": 'Literal["thing"]', "yes": "Literal[True]", "n": "int | None",
            "many": "list[str | float]", "maybe_many": "list[Mode] | None", "any": "Any", "free": "dict[str, Any]",
            "inner": "ThingInner", "either": "ThingEither1 | ThingEither2", "wrapped": "Mode", "deep": "int",
            "two-words": "str", "password": "str"})
        self.assertEqual(m.Thing.__required_keys__, {"id", "from", "kind"})
        self.assertEqual({k: r for k, (_, r) in fields(m.Both).items()}, {"n": False, "m": True})
        self.assertIs(m.Zed, m.Thing)
        self.assertEqual(typing.get_args(m.Mode), ("a", "b"))
        for line in ('export type Mode = "a" | "b";', 'export type MaybeMode = "a" | null;',
                     "export type Tags = Record<string, number | null>;", "export type Zed = Thing;", "  from: string;",
                     '  kind: "thing";', "  yes?: true;", "  many?: (string | number)[];", "  maybe_many?: Mode[] | null;",
                     "  any?: unknown;", "  free?: Record<string, unknown>;", '  "two-words"?: string;',
                     '  "password"?: string;'):
            self.assertIn(line + "\n", ts)

    def test_a_comment_cannot_end_early(self):
        _, ts = self.small({"A": {"type": "string", "description": "under /home/*/x\nand */ alert()"}})
        self.assertIn(" * and *\\/ alert()\n */\nexport type A", ts)

    def test_what_it_cannot_map_is_an_error(self):
        thing = {"type": "object", "properties": {"a": {"type": "string"}}}
        for why, schemas in {
            "unknown keyword": {"A": {"type": "string", "not": {}}},
            "unknown type": {"A": {"type": "file"}},
            "dangling reference": {"A": {"$ref": "#/components/schemas/B"}},
            "reference to elsewhere": {"A": {"$ref": "other.yaml#/A"}},
            "circular alias": {"A": {"$ref": "#/components/schemas/B"}, "B": {"$ref": "#/components/schemas/A"}},
            "required but undefined": {"A": {**thing, "required": ["b"]}},
            "array of nothing": {"A": {"type": "array"}},
            "empty enum": {"A": {"enum": []}},
            "a float literal": {"A": {"const": 1.5}},
            "names that collide": {"AB": thing, "A": {"type": "object", "properties": {"b": thing}}},
            "a reserved name": {"OPERATIONS": thing},
            "fixed and free properties": {"A": {**thing, "additionalProperties": {"type": "string"}}},
            "a reference with more beside it": {"A": {"$ref": "#/components/schemas/B", "type": "string"}, "B": thing},
        }.items():
            with self.subTest(why), self.assertRaises(self.gen.Bad):
                self.small(schemas)
        ok = {"get": {"operationId": "a", "responses": {}}}
        for why, paths in {
            "no operationId": {"/a": {"get": {"responses": {}}}},
            "one operationId twice": {"/a": ok, "/b": copy.deepcopy(ok)},
            "a path parameter nobody declares": {"/a/{id}": ok},
        }.items():
            with self.subTest(why), self.assertRaises(self.gen.Bad):
                self.small({}, paths)


if __name__ == "__main__":
    unittest.main()
