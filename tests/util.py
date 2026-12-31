"""Shared helpers for the recallpatrol tests: temporary memories, quiet CLI runs, small lookups."""
import contextlib
import io
import json
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import recallpatrol as RP  # noqa: E402

ASOF = "2026-12-30"
_HOLDERS: list[tempfile.TemporaryDirectory] = []


def quiet(func, args):
    """Run a CLI entry point with captured streams; returns (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = func(args)
        except SystemExit as exc:      # argparse exits on usage errors
            code = exc.code if isinstance(exc.code, int) else RP.EXIT_USAGE
    return code, out.getvalue(), err.getvalue()


def sandbox() -> pathlib.Path:
    holder = tempfile.TemporaryDirectory()
    _HOLDERS.append(holder)
    return pathlib.Path(holder.name)


def note(name, body, kind="project", description="A note", modified=None, extra=""):
    """One memory file with frontmatter, as an agent writes it."""
    head = f"---\nname: {name}\ndescription: {description}\ntype: {kind}\n"
    head += f"modified: {modified}\n" if modified else ""
    head += extra + "---\n\n"
    return head + body + "\n"


def index(*names, hooks=None):
    """An index with one line per memory file."""
    lines = "".join(f"- [{name}]({name}.md) — {(hooks or {}).get(name, 'a hook')}\n" for name in names)
    return "# Memory index\n\n" + lines


def memory(files, index_text=None, root=None):
    """A memory directory under a temporary folder; files is {name: text}."""
    root = root or sandbox() / "memory"
    root.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    if index_text is not None:
        (root / "MEMORY.md").write_text(index_text, encoding="utf-8")
    return root


def one(body, **kwargs):
    """A memory with one file and its index line; the file name is `a`."""
    return memory({"a.md": note("a", body, **kwargs)}, index("a"))


def audit_json(path, *args):
    code, out, err = quiet(RP.main, ["audit", str(path), "-f", "json", "--asof", ASOF, *map(str, args)])
    return code, json.loads(out), err


def audit_text(path, *args):
    return quiet(RP.main, ["audit", str(path), "--asof", ASOF, *map(str, args)])


def diff_json(old, new, *args):
    code, out, err = quiet(RP.main, ["diff", str(old), str(new), "-f", "json", "--asof", ASOF, *map(str, args)])
    return code, json.loads(out), err


def found(report, code, where=None):
    """The findings of one code, optionally in one entry."""
    return [item for item in report["findings"] if item["code"] == code and (where is None or item["where"] == where)]


def codes(report):
    return sorted({item["code"] for item in report["findings"]})
