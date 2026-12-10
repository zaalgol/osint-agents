"""PreToolUse hook: refuse Edit/Write on an Alembic migration that is already on main.

Why: an applied migration that is edited afterwards creates silent drift. Existing
databases keep the old schema, new ones (including the throwaway test databases) get the
edited one, and the integrity triggers live in a migration. CLAUDE.md states the rule;
this hook enforces it for the file-editing tools.

"Applied" means: the file exists at the same path in origin/main, or in local main when
there is no remote ref. No fetch is done, so the answer is as fresh as the last fetch.

Failure policy:
- A path that is not in the migrations directory is never blocked, whatever goes wrong.
- A path in the migrations directory is blocked when the script cannot tell whether the
  file is on main.

Protocol (https://code.claude.com/docs/en/hooks): the event arrives as JSON on stdin;
exit 0 means no decision, exit 2 blocks the call and stderr is shown to Claude.

Standard library only, and no git call unless the path has a `migrations` component, so
ordinary edits cost one interpreter start.
"""

from __future__ import annotations

import json
import os
import sys

# alembic.ini: script_location = %(here)s/migrations, default version location.
MIGRATIONS_DIR = ("migrations", "versions")
REFS = ("refs/remotes/origin/main", "refs/heads/main")
GIT_TIMEOUT_S = 5

ALLOW, BLOCK = 0, 2

ADVICE = (
    "Do not change it. Schema changes need a new migration:\n"
    '    uv run python -m alembic revision -m "..."\n'
    "then edit the new file under migrations/versions/. A new migration that is not on "
    "main yet can be edited freely. If the user really wants this file changed, stop and "
    "ask them; do not use another tool or a shell command to get around this hook."
)


class CannotTell(Exception):
    """Git could not answer; the caller decides whether that blocks."""


def _git(cwd: str, *args: str) -> str:
    import subprocess

    try:
        proc = subprocess.run(
            ["git", "-C", cwd, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=GIT_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise CannotTell(f"git {args[0]} did not run: {exc}") from exc
    if proc.returncode != 0:
        raise CannotTell(f"git {args[0]} failed: {proc.stderr.strip() or proc.returncode}")
    return proc.stdout


def _parts(path: str) -> list[str]:
    """Path components, comparable across separators and filesystem case."""
    return [p.casefold() for p in path.replace("\\", "/").split("/") if p]


def _existing_dir(path: str) -> str:
    """Nearest existing ancestor directory: a new file's folder may not exist yet."""
    current = os.path.dirname(path)
    while not os.path.isdir(current):
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    return current


def _relative_parts(path: str, root: str) -> list[str] | None:
    """`path` relative to `root` as casefolded parts, or None when it is outside."""
    path_parts, root_parts = _parts(path), _parts(root)
    if path_parts[: len(root_parts)] != root_parts:
        return None
    return path_parts[len(root_parts) :]


def _in_migrations(relative: list[str] | None) -> bool:
    n = len(MIGRATIONS_DIR)
    return relative is not None and len(relative) > n and tuple(relative[:n]) == MIGRATIONS_DIR


def _block(path: str, why: str) -> int:
    print(f"Blocked: {path}\n{why}\n{ADVICE}", file=sys.stderr)
    return BLOCK


def decide(event: dict) -> int:
    tool_input = event.get("tool_input")
    file_path = tool_input.get("file_path") if isinstance(tool_input, dict) else None
    if not isinstance(file_path, str) or not file_path:
        return ALLOW

    # The docs say file_path is absolute; resolve against the event's cwd in case it is not.
    cwd = event.get("cwd")
    base = cwd if isinstance(cwd, str) and cwd else os.getcwd()
    # realpath also collapses `..`, follows links/junctions and expands 8.3 short names.
    path = os.path.realpath(os.path.join(base, file_path))

    # Fast exit for everything that cannot be a migration: no git, no further work.
    if MIGRATIONS_DIR[0] not in _parts(path):
        return ALLOW

    # This file is <project>/.claude/hooks/<name>.py.
    project = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
    # What we know without git: is the path in this checkout's migrations directory?
    known_inside = _in_migrations(_relative_parts(path, project))

    try:
        # Ask git which checkout the file is in, so a linked worktree of this repository
        # is covered too. Another repository's migrations are none of our business.
        out = _git(
            _existing_dir(path),
            "rev-parse", "--path-format=absolute", "--show-toplevel", "--git-common-dir",
        ).splitlines()
        ours = _git(project, "rev-parse", "--path-format=absolute", "--git-common-dir").strip()
        if len(out) != 2:
            raise CannotTell("unexpected git rev-parse output")
        toplevel, common = out
        if _parts(os.path.realpath(common)) != _parts(os.path.realpath(ours)):
            return ALLOW
        relative = _relative_parts(path, os.path.realpath(toplevel))
        if not _in_migrations(relative):
            return ALLOW
        known_inside = True

        ref = None
        for candidate in REFS:
            try:
                _git(toplevel, "rev-parse", "--verify", "--quiet", f"{candidate}^{{commit}}")
            except CannotTell:
                continue
            ref = candidate
            break
        if ref is None:
            raise CannotTell("neither origin/main nor a local main branch exists")

        # List the directory and compare casefolded: git paths are case-sensitive, the
        # filesystem here is not, so an exact-path lookup could be dodged by case.
        listing = _git(
            toplevel, "-c", "core.quotepath=off",
            "ls-tree", "-r", "-z", "--name-only", ref, "--", "/".join(MIGRATIONS_DIR) + "/",
        )
        applied = {tuple(_parts(name)) for name in listing.split("\0") if name}
    except CannotTell as exc:
        if known_inside:
            return _block(
                file_path,
                f"This is in the migrations directory and the hook could not check whether "
                f"it is already on main ({exc}), so it is treated as applied.",
            )
        return ALLOW

    if tuple(relative) in applied:
        short = ref.removeprefix("refs/remotes/").removeprefix("refs/heads/")
        return _block(
            file_path,
            f"This migration exists on {short}, so it counts as applied. "
            "Applied migrations are never edited (CLAUDE.md, Conventions).",
        )
    return ALLOW


def main() -> int:
    raw = sys.stdin.buffer.read()
    try:
        event = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        event = None
    if not isinstance(event, dict):
        # No path to judge, so nothing to block.
        print("protect_applied_migrations: unreadable hook input, not blocking", file=sys.stderr)
        return ALLOW
    try:
        return decide(event)
    except Exception as exc:  # noqa: BLE001 - an internal error must follow the failure policy
        tool_input = event.get("tool_input")
        file_path = str(tool_input.get("file_path", "")) if isinstance(tool_input, dict) else ""
        # Lexical only: whatever failed above may fail again here.
        parts = _parts(os.path.normpath(file_path)) if file_path else []
        n = len(MIGRATIONS_DIR)
        if any(tuple(parts[i : i + n]) == MIGRATIONS_DIR for i in range(len(parts) - n)):
            return _block(
                file_path,
                f"The hook hit an internal error ({type(exc).__name__}: {exc}) on a path in "
                "the migrations directory, so it is treated as applied.",
            )
        print(f"protect_applied_migrations: internal error, not blocking: {exc}", file=sys.stderr)
        return ALLOW


if __name__ == "__main__":
    sys.exit(main())
