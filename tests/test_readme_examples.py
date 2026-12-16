"""Run the README "Quick Start (CLI)" commands and check the exit codes they document."""

from __future__ import annotations

import re
import shlex
import shutil
from pathlib import Path

import pytest

from agent_evidence.cli import main

ROOT = Path(__file__).resolve().parents[1]
_EXIT_COMMENT = re.compile(r"#.*\(exit (\d)\)")


def _quick_start_commands() -> list[tuple[list[str], int]]:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    section = readme.split("## Quick Start (CLI)", 1)[1].split("\n## ", 1)[0]
    commands: list[tuple[list[str], int]] = []
    for block in re.findall(r"```bash\n(.*?)```", section, flags=re.DOTALL):
        expected = 0
        for line in block.replace("\\\n", " ").splitlines():
            stripped = line.strip()
            match = _EXIT_COMMENT.match(stripped)
            if match:
                expected = int(match.group(1))
            if stripped.startswith("agent-evidence "):
                argv = shlex.split(stripped.split(" #", 1)[0])[1:]
                commands.append((argv, expected))
                expected = 0
    return commands


COMMANDS = _quick_start_commands()


def test_readme_quick_start_has_allow_review_and_block_examples() -> None:
    gate_exits = sorted(code for argv, code in COMMANDS if argv[0] == "gate")
    assert {0, 1, 2} <= set(gate_exits)


def test_readme_quick_start_commands_exit_as_documented(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    shutil.copytree(ROOT / "fixtures", tmp_path / "fixtures")
    monkeypatch.chdir(tmp_path)
    ran = 0
    for argv, expected in COMMANDS:
        if argv[0] == "import":  # needs the reader's own JUnit file
            continue
        argv = [arg.replace("$SIGNING_KEY", "readme-test-key") for arg in argv]
        assert main(argv) == expected, " ".join(argv)
        ran += 1
    assert ran >= 7
