"""The PreToolUse hook that refuses `uv sync` without `--extra dev --extra media`.

The hook is run the way Claude Code runs it: as a subprocess with the event as JSON on
stdin. Exit 0 lets the call through; exit 2 blocks it and stderr is the message Claude
sees. Unlike the migrations hook, this one allows on any error, because it runs before
every shell command.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / ".claude" / "hooks" / "require_uv_sync_extras.py"
FIX = "uv sync --extra dev --extra media"

HEREDOC_COMMIT = """git add -A && git commit -m "$(cat <<'EOF'
Document the rule

Never run a plain uv sync here.
uv sync
EOF
)\""""


def run_hook(stdin: str | bytes):
    data = stdin.encode("utf-8") if isinstance(stdin, str) else stdin
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT)],
        input=data, capture_output=True, timeout=60, check=False,
    )


def event(command: object, tool: str = "Bash") -> str:
    return json.dumps({
        "session_id": "s", "cwd": "C:\\code\\project", "hook_event_name": "PreToolUse",
        "tool_name": tool, "tool_use_id": "toolu_1",
        "tool_input": {"command": command, "description": "d", "timeout": 120000,
                       "run_in_background": False},
    })


BLOCKED = [
    "uv sync",
    "uv sync --extra dev",
    "uv sync --extra media",
    "uv sync --extra=dev",
    "uv sync --frozen",
    "uv sync --extra dev --extra docs",
    "uv sync --all-extras --no-extra media",
    "cd web && uv sync",
    "cd web; uv sync",
    "cd web\nuv sync",
    "uv sync | tail -5",
    "uv sync 2>&1 | tail -5",
    "uv sync || echo failed",
    "uv lock && uv sync && uv run python -m pytest",
    # one correct, one plain: each invocation is judged separately
    f"{FIX} && cd web && uv sync",
    f"uv sync; {FIX}",
    "UV_HTTP_TIMEOUT=60 uv sync",
    "A=1 B=2 uv sync --extra dev",
    "env UV_HTTP_TIMEOUT=60 uv sync",
    "env -u VIRTUAL_ENV uv sync",
    "uv --directory web sync",
    "uv --quiet --project . sync --extra dev",
    "uv -q sync",
    "uv.exe sync",
    "/usr/local/bin/uv sync",
    "'uv' sync",
    "uv sync \\\n  --extra dev",
    "(cd web && uv sync)",
    "if true; then uv sync; fi",
    "time uv sync",
    "echo \"$(uv sync)\"",
    "echo `uv sync`",
    "bash -c 'uv sync'",
    "bash -lc \"cd web && uv sync\"",
    "eval 'uv sync'",
    "python -m uv sync",
    "uv sync # --extra dev --extra media",
    "uv sync --extra dev > log.txt --extra-index-url https://example.invalid",
]

ALLOWED = [
    FIX,
    "uv sync --extra media --extra dev",
    "uv sync --extra=dev --extra=media",
    "uv sync --extra dev --extra=media",
    "uv sync --all-extras",
    "uv sync --extra dev --extra media --extra docs",
    "uv sync --frozen --extra dev --extra media",
    "uv sync --locked --extra dev --extra media --no-progress",
    "uv sync --extra dev \\\n  --extra media",
    f"cd web && {FIX}",
    f"UV_HTTP_TIMEOUT=60 {FIX} 2>&1 | tail -5",
    "uv --directory web sync --extra dev --extra media",
    f"{FIX} && uv sync --all-extras",
    "bash -c 'uv sync --extra dev --extra media'",
    "python -m uv sync --all-extras",
    # help is not a sync
    "uv sync --help",
    "uv sync -h",
    "uv help sync",
    "uv --help",
    # mentions of the text, not runs
    'echo "uv sync"',
    "echo uv sync",
    "echo 'run uv sync first'",
    'grep -rn "uv sync" .',
    "grep -rn uv\\ sync README.md",
    'git commit -m "Run uv sync after dependency changes"',
    "git commit -m 'fix; uv sync && done'",
    'git log --grep="uv sync"',
    HEREDOC_COMMIT,
    "cat > notes.txt <<EOF\nuv sync\nEOF",
    "cat <<-'EOF'\n\tuv sync\n\tEOF\necho done",
    "# uv sync",
    "ls # then uv sync",
    # other uv subcommands and unrelated commands
    "uv run python -m pytest -m 'not integration'",
    "uv pip sync requirements.txt",
    "uv lock",
    "uv add httpx",
    "uv run python -m osint doctor",
    "git status",
    "rsync -a src/ dst/",
    "aws s3 sync . s3://bucket",
    "command -v uv",
    "ls -la && git diff --stat",
    "",
]


@pytest.mark.parametrize("command", BLOCKED)
def test_blocked(command: str) -> None:
    result = run_hook(event(command))
    assert result.returncode == 2, result.stderr.decode()
    assert FIX in result.stderr.decode()


@pytest.mark.parametrize("command", ALLOWED)
def test_allowed(command: str) -> None:
    result = run_hook(event(command))
    assert result.returncode == 0, result.stderr.decode()
    assert result.stdout == b""
    assert result.stderr == b""


def test_message_names_only_the_offending_invocation() -> None:
    result = run_hook(event(f"{FIX} --frozen && cd web && uv sync --locked"))
    assert result.returncode == 2
    message = result.stderr.decode()
    assert "    uv sync --locked" in message.splitlines()
    assert "--frozen" not in message.split("Run this instead")[0]


@pytest.mark.parametrize(
    "stdin",
    [
        b"",
        b"not json",
        b"{",
        b"\xff\xfe\x00",
        "[]",
        "null",
        '"uv sync"',
        "{}",
        json.dumps({"tool_name": "Bash"}),
        json.dumps({"tool_name": "Bash", "tool_input": None}),
        json.dumps({"tool_name": "Bash", "tool_input": "uv sync"}),
        json.dumps({"tool_name": "Bash", "tool_input": {}}),
        json.dumps({"tool_name": "Bash", "tool_input": {"command": None}}),
        json.dumps({"tool_name": "Bash", "tool_input": {"command": ["uv", "sync"]}}),
        json.dumps({"tool_name": "Bash", "tool_input": {"command": 7}}),
    ],
)
def test_malformed_input_is_allowed(stdin: str | bytes) -> None:
    result = run_hook(stdin)
    assert result.returncode == 0
    assert result.stdout == b""


@pytest.mark.parametrize(
    "command",
    [
        'uv sync "unterminated',
        "uv sync 'unterminated",
        "uv sync $'unterminated",
        "echo " + "$(" * 3000 + "uv sync",
    ],
)
def test_unparseable_command_is_allowed(command: str) -> None:
    """Failing open is the policy: a parse failure must not stop shell work."""
    result = run_hook(event(command))
    assert result.returncode == 0
    assert result.stdout == b""


def test_registered_for_bash_next_to_the_migrations_hook() -> None:
    settings = json.loads((SCRIPT.parents[1] / "settings.json").read_text(encoding="utf-8"))
    entries = settings["hooks"]["PreToolUse"]
    by_matcher = {entry["matcher"]: entry["hooks"] for entry in entries}
    assert SCRIPT.name in by_matcher["Bash"][0]["command"]
    assert "protect_applied_migrations.py" in by_matcher["Edit|Write"][0]["command"]
