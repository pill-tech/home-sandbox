"""skills/: portable agent skills (agentskills.io): frontmatter, size, and that what they say about hsbx is so."""
import os
import re
import unittest

from helpers import REPO

try:
    import yaml
except ImportError:  # CI and the build boxes install python3-yaml
    yaml = None

SKILLS = os.path.join(REPO, "skills")


def read(*rel):
    with open(os.path.join(REPO, *rel), encoding="utf-8") as f:
        return f.read()


class Skills(unittest.TestCase):
    def skills(self):
        names = sorted(d for d in os.listdir(SKILLS) if os.path.isdir(os.path.join(SKILLS, d)))
        self.assertIn("home-sandbox", names)
        for name in names:
            text = read("skills", name, "SKILL.md")
            m = re.fullmatch(r"---\n(.*?)\n---\n(.*)", text, re.S)
            self.assertIsNotNone(m, f"{name}: no frontmatter")
            yield name, m.group(1), m.group(2)

    @unittest.skipIf(yaml is None, "python3-yaml not installed")
    def test_frontmatter(self):
        for name, front, _ in self.skills():
            meta = yaml.safe_load(front)
            self.assertLessEqual(set(meta), {"name", "description", "license", "compatibility", "metadata",
                                             "allowed-tools"})
            self.assertEqual(meta["name"], name)
            self.assertRegex(name, r"^[a-z0-9]+(-[a-z0-9]+)*$")
            self.assertLessEqual(len(name), 64)
            self.assertTrue(0 < len(meta["description"].strip()) <= 1024)
            self.assertIn("Use when", meta["description"])
            self.assertEqual(meta["license"], "MIT OR Apache-2.0")
            self.assertTrue(all(isinstance(v, str) for v in meta["metadata"].values()), "metadata maps text to text")

    def test_body(self):
        for name, _, body in self.skills():
            self.assertLess(body.count("\n"), 250, name)
            self.assertEqual(body.count("```") % 2, 0, name)
            self.assertNotRegex(body, r"(?i)\b(claude|cursor ide|copilot|gemini|chatgpt|codex)\b", name)
            self.assertNotRegex(body, r"(?i)\bpill\b(?!-tech/home-sandbox)", name)

    def test_commands_flags_and_tools_exist(self):
        args, mcp = read("orchestrator", "crates", "hsbx", "src", "args.rs"), read(
            "orchestrator", "crates", "hsbx", "src", "mcp.rs")
        commands = set(re.findall(r'^        name: "([a-z]+)",$', args, re.M))
        flags = set(re.findall(r'"(--[a-z-]+)"', args)) | {"--json"}
        tools = set(re.findall(r'tool!\(\s*"([a-z_]+)"', mcp))
        self.assertEqual(len(tools), 29)
        for name, _, body in self.skills():
            used = re.findall(r"\bhsbx (?:--json )?([a-z]+)\b(?! (?:CLI|itself))", " ".join(re.findall(
                r"```sh\n.*?```|`[^`\n]+`", body, re.S)))
            self.assertGreater(len(used), 5)
            self.assertEqual(set(used) - commands, set(), name)
            ours = re.sub(r" -- .*", "", body)  # past `--` the flags are the guest command's
            self.assertEqual(set(re.findall(r"(?<![\w-])--[a-z][a-z-]+", ours)) - flags, set(), name)
            named = set(re.findall(r"`((?:sandbox|files|process|endpoint)_[a-z]+)`", body))
            self.assertGreater(len(named), 4)
            self.assertEqual(named - tools, set(), name)


if __name__ == "__main__":
    unittest.main()
