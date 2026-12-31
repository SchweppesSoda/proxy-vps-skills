"""Compare source, personal copies and ProxyConfig's routing auditor offline."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = Path(".github/workflows/check-rule-sources.yml")
ROUTING_ACTION = "./.github/actions/check-routing"
AUDITOR = Path("skills/proxy-rule-policy-routing/scripts/audit_rule_policy_refs.py")
REPOSITORY = "SchweppesSoda/proxy-vps-skills"


def git(root: Path, *args: str) -> bytes:
    return subprocess.run(
        ["git", "--no-optional-locks", "-C", str(root), *args], check=True,
        capture_output=True, env={**os.environ, "GIT_NO_LAZY_FETCH": "1"},
    ).stdout


def files(directory: Path) -> dict[str, Path]:
    ignored = {"__pycache__", ".pytest_cache", ".git", ".DS_Store"}
    return {
        path.relative_to(directory).as_posix(): path for path in directory.rglob("*")
        if path.is_file() and path.suffix not in {".pyc", ".pyo"}
        and not ignored.intersection(path.relative_to(directory).parts)
    }


def normalized(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n")


def compare(source: Path, installed: Path) -> dict:
    expected, actual = files(source), files(installed)
    changed = sorted(name for name in expected.keys() & actual.keys()
                     if normalized(expected[name].read_bytes()) != normalized(actual[name].read_bytes()))
    missing = sorted(expected.keys() - actual.keys())
    extra = len(actual.keys() - expected.keys())
    return {"status": "different" if changed or missing or extra else "match",
            "files": len(expected), "changed": changed, "missing": missing, "extra": extra}


def mapping_lines(text: str) -> list[str]:
    """Ignore comments and multiline scalars, including shell and embedded YAML."""
    lines = []
    scalar_indent = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if scalar_indent is not None and indent > scalar_indent:
            continue
        line = re.sub(r"\s+#.*$", "", line).rstrip()
        scalar_indent = indent if re.search(r":\s*[>|][-+0-9]*$", line) else None
        lines.append(line)
    return lines


def routing_sources(lines: list[str]) -> tuple[list[str], int]:
    pins, calls = [], 0
    item_indent = None
    for index, line in enumerate(lines):
        # Accept step-list fragments too, but never a similarly named
        # field in env, with, or a workflow trigger.
        if line.lstrip().startswith("- ") and (index == 0 or lines[index - 1].strip() == "steps:"):
            item_indent = len(line) - len(line.lstrip())
        if item_indent is None:
            continue
        if len(line) - len(line.lstrip()) < item_indent:
            item_indent = None
            continue
        step = re.fullmatch(r"( *)(- )?uses:\s*(\S+)", line)
        if not step or len(step[1]) + len(step[2] or "") != item_indent + 2:
            continue
        action = step[3].strip("'\"")
        if action == ROUTING_ACTION:
            calls += 1
            continue
        if not action.startswith("actions/checkout@"):
            continue
        indent = item_indent + 2
        if index + 1 >= len(lines) or lines[index + 1] != " " * indent + "with:":
            continue
        fields = {}
        for row in lines[index + 2:]:
            if len(row) - len(row.lstrip()) <= indent:
                break
            match = re.fullmatch(r" +(repository|ref):\s*(.*)", row)
            if match:
                fields.setdefault(match[1], []).append(match[2].strip().strip("'\""))
        if REPOSITORY.casefold() in [v.casefold() for v in fields.get("repository", [])]:
            if len(fields["repository"]) != 1 or len(fields.get("ref", [])) != 1:
                raise ValueError("ambiguous checkout")
            pins.append(fields["ref"][0])
    return pins, calls


def workflow_pin(text: str, proxy: Path | None = None) -> str:
    """Accept one direct checkout or one explicit call to the reviewed composite."""
    pins, calls = routing_sources(mapping_lines(text))
    if calls:
        if calls != 1 or pins or proxy is None:
            raise ValueError("ambiguous routing source")
        action = proxy / ROUTING_ACTION / "action.yml"
        if not action.resolve().is_relative_to(proxy.resolve()) or not action.is_file():
            raise ValueError("routing action unavailable")
        lines = mapping_lines(action.read_text(encoding="utf-8-sig"))
        if not any(re.fullmatch(r""" +using:\s*['"]?composite['"]?""", line) for line in lines):
            raise ValueError("expected a composite action")
        pins, nested = routing_sources(lines)
        if nested:
            raise ValueError("recursive routing action")
    if len(pins) != 1 or not re.fullmatch(r"[0-9a-fA-F]{40}", pins[0]):
        raise ValueError("expected one fixed checkout")
    return pins[0].lower()


def inspect(root: Path, install: Path, proxy: Path, names: list[str]) -> tuple[dict, int]:
    head = git(root, "rev-parse", "HEAD").decode().strip()
    dirty = bool(git(root, "status", "--porcelain", "--", "skills"))
    copies = {name: compare(root / "skills" / name, install / name) for name in names}
    report = {"head": head, "skills_dirty": dirty, "installed": copies, "ci": {}}
    code = int(dirty or any(item["status"] != "match" for item in copies.values()))
    workflow = proxy / WORKFLOW
    if not workflow.is_file():
        report["ci"]["status"] = "workflow-unavailable"
        return report, 2
    try:
        pin = workflow_pin(workflow.read_text(encoding="utf-8-sig"), proxy)
    except ValueError:
        report["ci"]["status"] = "missing-or-ambiguous-pin"
        return report, 2
    report["ci"]["pin"] = pin
    try:
        reviewed = git(root, "show", f"{pin}:{AUDITOR.as_posix()}")
    except subprocess.CalledProcessError:
        report["ci"]["status"] = "pinned-auditor-unavailable"
        return report, 2
    if normalized(reviewed) != normalized((root / AUDITOR).read_bytes()):
        report["ci"]["status"] = "different-auditor"
        code = 1
    else:
        report["ci"]["status"] = "match" if pin == head else "same-auditor-different-commit"
    return report, code


def main(argv: list[str] | None = None) -> int:
    names = sorted(path.name for path in (ROOT / "skills").iterdir() if (path / "SKILL.md").is_file())
    parser = argparse.ArgumentParser(description=__doc__)
    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    parser.add_argument("--install-root", type=Path, default=home / "skills")
    parser.add_argument("--proxyconfig-root", type=Path, default=ROOT.parent / "ProxyConfig")
    parser.add_argument("--skill", action="append", choices=names, help="Limit installed copies, repeatable")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        result, code = inspect(ROOT, args.install_root.expanduser(), args.proxyconfig_root.expanduser(),
                               args.skill or names)
    except (OSError, subprocess.CalledProcessError, UnicodeError) as error:
        print(f"Local comparison unavailable ({type(error).__name__})", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Source {result['head']}  skills_dirty={result['skills_dirty']}")
        for name, item in result["installed"].items():
            print(f"{name}  {item['status']}  files={item['files']}  extra={item['extra']}")
            for field in ("changed", "missing"):
                for path in item[field]:
                    print(f"  {field} {path}")
        print(f"CI {result['ci'].get('pin', '-')}  {result['ci']['status']}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
