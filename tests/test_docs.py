"""The documentation against the code: frontmatter, the code table, the README transcripts and
commands, the test count, the workflow's names, pins and matrix."""
import re
import subprocess
import sys
import unittest

import recallpatrol as RP
from util import ROOT

README = (ROOT / "README.md").read_text(encoding="utf-8")
SKILL = (ROOT / "SKILL.md").read_text(encoding="utf-8")
WORKFLOW = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")


def engine(*args):
    return subprocess.run([sys.executable, "-I", "recallpatrol.py", *args], capture_output=True, text=True, cwd=ROOT, timeout=120)


def block(after):
    """What follows the command line `after` in its console block, up to the closing fence."""
    begin = README.index("\n", README.index(after)) + 1
    return README[begin:README.index("```", begin)]


def flat(text):
    return " ".join(text.split())


class DocumentTests(unittest.TestCase):
    def test_skill_frontmatter(self):
        name = re.search(r"^name: (.+)$", SKILL, re.M).group(1)
        version = re.search(r"^version: (.+)$", SKILL, re.M).group(1)
        description = re.search(r'^description: "(.+)"$', SKILL, re.M).group(1)   # one line: every frontmatter reader sees it
        self.assertEqual((name, version), ("recallpatrol", RP.VERSION))
        self.assertTrue(50 <= len(description) <= 1024, len(description))
        self.assertIn("MEMORY.md", description)
        self.assertIn("offline", description)

    def test_code_tables(self):
        rows = [f"| {code} | {severity} | {title} |" for code, (severity, title) in RP.CODES.items()]
        for text in (README, (ROOT / "references/finding-codes.md").read_text(encoding="utf-8")):
            self.assertEqual([line for line in text.splitlines() if line.startswith("| RP-")], rows)

    def test_readme_transcripts_are_real_output(self):
        self.assertEqual(block("$ python3 recallpatrol.py audit examples/changed --asof 2026-12-30"),
                         engine("audit", "examples/changed", "--asof", "2026-12-30").stdout.rstrip("\n") + "\n")
        self.assertEqual(block("$ python3 recallpatrol.py diff examples/clean examples/changed --asof 2026-12-30"),
                         engine("diff", "examples/clean", "examples/changed", "--asof", "2026-12-30").stdout.rstrip("\n") + "\n")
        self.assertEqual(block("$ python3 recallpatrol.py audit examples/clean --asof 2026-12-30"),
                         engine("audit", "examples/clean", "--asof", "2026-12-30").stdout.rstrip("\n") + "\n")
        head = "\n".join(engine("audit", "examples/memory", "--asof", "2026-12-30").stdout.split("\n")[:13]).rstrip("\n")
        self.assertTrue(block("$ python3 recallpatrol.py audit examples/memory --asof 2026-12-30").startswith(head))

    def test_every_readme_command_runs_as_documented(self):
        commands = [line[2:].strip() for line in README.splitlines() if line.startswith("$ ")]
        self.assertEqual(len(commands), 11)
        for command in commands:
            if not command.startswith("$ python3 recallpatrol.py ") or "PATH" in command or "OLD NEW" in command or "--out" in command:
                continue   # the option placeholders; --out writes into the folder and is tested in test_cli
            args = command.split(" ")[2:]
            if "--asof" not in args:
                args += ["--asof", "2026-12-30"]
            result = engine(*args)
            self.assertEqual(result.returncode, 1 if ("examples/changed" in command or "examples/memory" in command) else 0, command)

    def test_test_count(self):
        count = unittest.TestLoader().discover(str(ROOT / "tests"), top_level_dir=str(ROOT / "tests")).countTestCases()
        self.assertIn(f"{count} tests, standard-library `unittest` only", flat(README))
        self.assertIn(f"{count} standard-library tests", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))

    def test_workflow(self):
        self.assertEqual(WORKFLOW.count("actions/checkout@11d5960a326750d5838078e36cf38b85af677262"), 2)
        self.assertEqual(WORKFLOW.count("actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065"), 2)
        self.assertIn('python-version: ["3.10", "3.11", "3.12", "3.13"]', WORKFLOW)
        self.assertIn("python3 -m unittest discover -s tests -t tests -v", WORKFLOW)
        for line in WORKFLOW.splitlines():
            match = re.match(r"\s+-? ?name: (.+)$", line)
            if match:
                name = match.group(1)
                self.assertTrue(": " not in name or name[0] in "\"'", line)   # a plain scalar, or quoted

    def test_security_and_skill_state_the_disclaimer(self):
        contributing = flat((ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8"))
        for text in (flat((ROOT / "SECURITY.md").read_text(encoding="utf-8")).lower(), contributing.lower()):
            self.assertRegex(text, r"static analysis is not proof")
        self.assertIn("NOT RUN, never PASS", contributing)
        self.assertIn("Standard library only", contributing)
        self.assertIn("Never call a tool or contact a server", contributing)
        self.assertIn(f"{len(RP.CODES)} finding codes", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))

    def test_examples_are_in_the_readme_and_the_rules_reference(self):
        for path in ("references/memory-rules.md", "references/finding-codes.md", "docs/DESIGN.md", "docs/RESEARCH.md", "SECURITY.md"):
            self.assertIn(path.split("/")[-1], README + SKILL)
        rules = (ROOT / "references/memory-rules.md").read_text(encoding="utf-8")
        for label, _regex in RP.RULES:
            self.assertIn(f"| {label} |", rules)
        for label in RP.LABELS:
            self.assertIn(f"| {label} |", rules)


if __name__ == "__main__":
    unittest.main()
