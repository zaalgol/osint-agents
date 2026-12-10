"""The PreToolUse hook that refuses edits to applied Alembic migrations.

The hook is run the way Claude Code runs it: as a subprocess with the event as JSON on
stdin. Each test gets a throwaway git repository holding a copy of the script, because
the script locates its project from its own path. Exit 0 lets the call through; exit 2
blocks it and stderr is the message Claude sees.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / ".claude" / "hooks" / "protect_applied_migrations.py"
APPLIED = "migrations/versions/20260101_aaaaaaaaaaaa_initial_schema.py"

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        check=True, capture_output=True,
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A repository whose main branch holds one applied migration."""
    root = tmp_path / "repo"
    (root / "migrations" / "versions").mkdir(parents=True)
    (root / ".claude" / "hooks").mkdir(parents=True)
    (root / "src").mkdir()
    shutil.copy(SCRIPT, root / ".claude" / "hooks" / SCRIPT.name)
    (root / APPLIED).write_text("# applied\n", encoding="utf-8")
    (root / "migrations" / "env.py").write_text("# env\n", encoding="utf-8")
    (root / "src" / "app.py").write_text("# app\n", encoding="utf-8")
    _git(root, "init", "-q", "-b", "main")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "init")
    return root


def run_hook(repo: Path, stdin: str | bytes, cwd: Path | None = None):
    data = stdin.encode("utf-8") if isinstance(stdin, str) else stdin
    return subprocess.run(
        [sys.executable, "-I", str(repo / ".claude" / "hooks" / SCRIPT.name)],
        input=data, capture_output=True, cwd=str(cwd or repo), timeout=60, check=False,
    )


def event(file_path: str, cwd: Path, tool: str = "Edit") -> str:
    tool_input = {"file_path": file_path}
    if tool == "Edit":
        tool_input |= {"old_string": "a", "new_string": "b"}
    else:
        tool_input |= {"content": "x"}
    return json.dumps({
        "session_id": "s", "cwd": str(cwd), "hook_event_name": "PreToolUse",
        "tool_name": tool, "tool_input": tool_input, "tool_use_id": "toolu_1",
    })


@pytest.mark.parametrize("tool", ["Edit", "Write"])
def test_applied_migration_is_blocked(repo: Path, tool: str):
    result = run_hook(repo, event(str(repo / APPLIED), repo, tool))
    assert result.returncode == 2
    message = result.stderr.decode()
    assert "alembic revision" in message  # says what to do instead
    assert "main" in message


def test_new_migration_is_allowed(repo: Path):
    new = repo / "migrations" / "versions" / "20260202_bbbbbbbbbbbb_add_table.py"
    # Not created yet (Write), and after `alembic revision` created it (Edit).
    assert run_hook(repo, event(str(new), repo, "Write")).returncode == 0
    new.write_text("# new\n", encoding="utf-8")
    assert run_hook(repo, event(str(new), repo, "Edit")).returncode == 0


def test_file_outside_migrations_is_allowed(repo: Path):
    assert run_hook(repo, event(str(repo / "src" / "app.py"), repo)).returncode == 0
    # Alembic's own plumbing is not a migration.
    assert run_hook(repo, event(str(repo / "migrations" / "env.py"), repo)).returncode == 0


@pytest.mark.skipif(os.name != "nt", reason="backslash paths and drive letters are Windows-only")
def test_windows_style_path_is_blocked(repo: Path):
    backslashed = str(repo / APPLIED).replace("/", "\\")
    assert "\\" in backslashed
    assert run_hook(repo, event(backslashed, repo)).returncode == 2
    # Case-insensitive filesystem: other spellings of the same file.
    assert run_hook(repo, event(backslashed.upper(), repo)).returncode == 2
    assert run_hook(repo, event(backslashed.lower(), repo)).returncode == 2
    # Forward slashes are accepted by Windows too.
    assert run_hook(repo, event(backslashed.replace("\\", "/"), repo)).returncode == 2


def test_dotdot_and_relative_paths_are_blocked(repo: Path):
    name = Path(APPLIED).name
    dotted = f"{repo}/src/../migrations/versions/../versions/{name}"
    assert run_hook(repo, event(dotted, repo)).returncode == 2
    assert run_hook(repo, event(APPLIED, repo)).returncode == 2
    assert run_hook(repo, event(f"../{APPLIED}", repo / "src")).returncode == 2


def test_applied_means_origin_main_when_it_exists(repo: Path):
    """A migration only on local main is not applied while origin/main exists."""
    _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    local_only = repo / "migrations" / "versions" / "20260303_cccccccccccc_local.py"
    local_only.write_text("# local\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "local only")
    assert run_hook(repo, event(str(local_only), repo)).returncode == 0
    assert run_hook(repo, event(str(repo / APPLIED), repo)).returncode == 2


def test_applied_on_main_is_blocked_from_another_branch(repo: Path):
    _git(repo, "switch", "-q", "-c", "feature")
    assert run_hook(repo, event(str(repo / APPLIED), repo)).returncode == 2


def test_blocks_when_it_cannot_tell(repo: Path):
    """No main and no origin/main: inside migrations blocks, outside does not."""
    _git(repo, "branch", "-m", "main", "trunk")
    result = run_hook(repo, event(str(repo / APPLIED), repo))
    assert result.returncode == 2
    assert "could not check" in result.stderr.decode()
    assert run_hook(repo, event(str(repo / "src" / "app.py"), repo)).returncode == 0


@pytest.mark.parametrize("stdin", [
    "", "not json", "[]", "null", '{"tool_input": null}', '{"tool_input": {}}',
    '{"tool_input": {"file_path": 7}}', b"\xff\xfe\x00",
])
def test_malformed_input_does_not_block(repo: Path, stdin):
    assert run_hook(repo, stdin).returncode == 0


def test_malformed_event_with_a_normal_path_does_not_block(repo: Path):
    """Missing and wrongly typed fields around a non-migration path."""
    stdin = json.dumps({"cwd": 5, "tool_input": {"file_path": str(repo / "src" / "app.py")}})
    assert run_hook(repo, stdin).returncode == 0
