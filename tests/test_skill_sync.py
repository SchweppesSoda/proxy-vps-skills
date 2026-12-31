from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools import check_skill_sync as sync


def checkout(pin: str) -> str:
    return f"""      - uses: actions/checkout@v5
        with:
          repository: '{sync.REPOSITORY}'
          ref: {pin} # reviewed
"""


class SkillSyncTests(unittest.TestCase):
    def test_copies_distinguish_customization_missing_and_extra(self):
        with tempfile.TemporaryDirectory() as directory:
            source, installed = [Path(directory) / name for name in ("source", "installed")]
            source.mkdir()
            (source / "SKILL.md").write_bytes(b"title\n")
            self.assertEqual(sync.compare(source, installed)["missing"], ["SKILL.md"])
            (installed / "__pycache__").mkdir(parents=True)
            (installed / "__pycache__/module.pyc").touch()
            (installed / ".DS_Store").touch()
            (installed / "SKILL.md").write_bytes(b"title\r\n")
            self.assertEqual(sync.compare(source, installed)["status"], "match")
            (installed / "SKILL.md").write_bytes(b"custom")
            (installed / "private").touch()
            result = sync.compare(source, installed)
            self.assertEqual(result["extra"], 1)
            self.assertEqual(result["changed"], ["SKILL.md"])
            self.assertNotIn("private", str(result))
            self.assertNotIn("custom", str(result))

    def test_pin_must_be_unique_fixed_and_in_the_correct_block(self):
        pin = "a" * 40
        unrelated = checkout("main").replace(sync.REPOSITORY, "Example/another")
        self.assertEqual(sync.workflow_pin(unrelated + checkout(pin) + unrelated), pin)
        for workflow in (unrelated, checkout("main"), checkout(pin) * 2,
                         checkout(pin).replace("actions/checkout", "unrelated/action"),
                         checkout("").split("ref:")[0] + "\n" + unrelated):
            with self.assertRaises(ValueError):
                sync.workflow_pin(workflow)

    def test_dirty_source_and_ci_drift_are_independent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / sync.AUDITOR).parent.mkdir(parents=True)
            (root / sync.AUDITOR).write_bytes(b"current")
            (root / sync.WORKFLOW).parent.mkdir(parents=True)
            (root / sync.WORKFLOW).write_text(checkout("a" * 40), encoding="utf-8")
            for head, dirty, blob, expected, code in (
                (b"a", b"", b"current", "match", 0),
                (b"b", b"", b"current", "same-auditor-different-commit", 0),
                (b"b", b"", b"older", "different-auditor", 1),
                (b"a", b"change", b"current", "match", 1),
                (b"b", b"", subprocess.CalledProcessError(1, "git"), "pinned-auditor-unavailable", 2),
            ):
                with patch.object(sync, "git", side_effect=[head * 40, dirty, blob]):
                    report, status = sync.inspect(root, root / "skills", root, ["proxy-rule-policy-routing"])
                self.assertEqual((report["ci"]["status"], status), (expected, code))

    def test_explicit_composite_checkout_and_old_workflow(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            action = root / sync.ROUTING_ACTION / "action.yml"
            action.parent.mkdir(parents=True)
            pin = "b" * 40
            other = checkout("main").replace(sync.REPOSITORY, "Example/another")
            action.write_text("runs:\n  using: composite\n  steps:\n" + other +
                              checkout(pin).replace("- uses:", "- name: Auditor\n        uses:"),
                              encoding="utf-8-sig")
            for call in ("      - uses: ./.github/actions/check-routing\n",
                         "      - name: Check\n        uses: './.github/actions/check-routing' # shared\n"):
                workflow = "jobs:\n  test:\n    steps:\n" + other + call
                self.assertEqual(sync.workflow_pin(workflow, root), pin)
                (root / sync.WORKFLOW).parent.mkdir(exist_ok=True)
                (root / sync.WORKFLOW).write_text(workflow, encoding="utf-8")
                (root / sync.AUDITOR).parent.mkdir(parents=True, exist_ok=True)
                (root / sync.AUDITOR).write_bytes(b"current")
                with patch.object(sync, "git", side_effect=[pin.encode(), b"", b"current"]):
                    report, status = sync.inspect(root, root / "skills", root, ["proxy-rule-policy-routing"])
                self.assertEqual((report["ci"]["pin"], status), (pin, 0))
            # An old workflow remains authoritative if an uncalled action happens to exist.
            self.assertEqual(sync.workflow_pin(checkout("a" * 40), root), "a" * 40)

    def test_no_implicit_fallback_or_ambiguous_routing_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            action = root / sync.ROUTING_ACTION / "action.yml"
            action.parent.mkdir(parents=True)
            call = "      - uses: ./.github/actions/check-routing\n"
            header = "runs:\n  using: composite\n  steps:\n"
            pinned = checkout("a" * 40)
            with self.assertRaises(ValueError):
                sync.workflow_pin(call, root)
            for body in (header, header + pinned * 2, header + checkout("main"),
                         header + pinned + call, header.replace("composite", "node20") + pinned,
                         header + pinned.replace("with:", "with:\n          ref: main")):
                action.write_text(body, encoding="utf-8")
                with self.assertRaises(ValueError):
                    sync.workflow_pin(call, root)
            action.write_text(header + pinned, encoding="utf-8")
            for workflow in (call * 2, pinned + call, call + checkout("b" * 40),
                             "# " + call, "      - run: |\n    " + call,
                             "env:\n  uses: ./.github/actions/check-routing\n",
                             "steps:\n  - name: Unrelated\n    env:\n      uses: ./.github/actions/check-routing\n",
                             call.replace("check-routing", "check-routing-old"),
                             call.replace("./.", "../."), "paths:\n  - '.github/actions/check-routing/**'\n"):
                with self.subTest(workflow=workflow), self.assertRaises(ValueError):
                    sync.workflow_pin(workflow, root)


class SkillMetadataTests(unittest.TestCase):
    def test_routing_entries_and_agent_prompts(self):
        entries = sorted((sync.ROOT / "skills").glob("*/SKILL.md"))
        self.assertEqual(len(entries), 6)
        for entry in entries:
            name = entry.parent.name
            with self.subTest(skill=name):
                preface, header, _ = entry.read_text(encoding="utf-8").split("---", 2)
                self.assertEqual(preface, "")
                self.assertIn("name: " + name, header.splitlines())
                self.assertRegex(header, r"(?m)^description: \S")
                agent = (entry.parent / "agents/openai.yaml").read_text(encoding="utf-8")
                self.assertIn("$" + name, agent)

    def test_local_links_and_headings(self):
        docs = [sync.ROOT / "README.md", sync.ROOT / "AGENTS.md", *(sync.ROOT / "skills").rglob("*.md")]
        for doc in docs:
            for url in re.findall(r"\[[^\]]*\]\(([^)]+)\)", doc.read_text(encoding="utf-8")):
                if "://" in url:
                    continue
                path, _, fragment = url.partition("#")
                target = doc.parent / path if path else doc
                with self.subTest(doc=doc.name, url=url):
                    self.assertTrue(target.is_file())
                    if fragment:
                        headings = re.findall(r"(?m)^#+ (.*)$", target.read_text(encoding="utf-8"))
                        self.assertIn(fragment, [re.sub(r"[^\w\s-]", "", h.lower()).strip().replace(" ", "-")
                                                 for h in headings])
