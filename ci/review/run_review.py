"""Headless three-rule review of a git diff, run through `claude -p`.

    python3 ci/review/run_review.py <base> <head> [--label NAME]

Why it looks the way it does:

* The run bills the Claude subscription, never the API: ANTHROPIC_API_KEY (and the
  gateway token) are removed from the child environment, and the run refuses to start
  if they are still there.
* The review is read-only by construction, not by prompt. `--tools` leaves only the
  read tools, Bash and Agent in the model's context; `--permission-mode dontAsk` denies
  every call that is not pre-approved; `--allowedTools` pre-approves reads and three
  read-only git subcommands.
* It depends on project files only (`--setting-sources project`, no MCP servers), so a
  CI runner without the developer's user settings and plugins behaves the same.
* The model returns findings through `--json-schema`; this script renders the text, so
  "No findings" is exact.

Standard library only. Exit code: 0 no findings, 1 findings, 2 the run failed.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROMPT_FILE = HERE / "review_prompt.md"
SCHEMA_FILE = HERE / "findings.schema.json"

# Built-in tools that exist for the model at all. Edit, Write, NotebookEdit and the web
# tools are not in the list, so they cannot even be attempted.
TOOLS = "Read,Grep,Glob,Bash,Agent"
# Calls that run without a prompt. Everything else is denied by dontAsk.
ALLOWED = [
    "Read", "Grep", "Glob",
    "Bash(git diff *)", "Bash(git log *)", "Bash(git show *)",
    "Agent(plugin-boundary-reviewer)",
]
# `git diff --output=<file>` writes a file, so the allow rules above need this exception.
# Deny rules win over allow rules. No MCP tools either.
DISALLOWED = ["Bash(*--output*)", "mcp__*"]

# Rule 1 is delegated to this subagent. If the diff touches plugin code and the subagent
# did not run, rule 1 was not checked, and the run is a failure, never "No findings".
RULE1_AGENT = "plugin-boundary-reviewer"
PLUGIN_PATHS = ("src/osint/plugins/", "plugins_local/")

BILLING_VARS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")
# Set by a parent Claude Code session; dropped so a run started from inside one behaves
# like a run started from a plain terminal or a CI job.
PARENT_SESSION_VARS = (
    "CLAUDECODE", "CLAUDE_PID", "CLAUDE_EFFORT", "CLAUDE_CODE_ENTRYPOINT",
    "CLAUDE_CODE_SSE_PORT", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_CHILD_SESSION",
    "CLAUDE_CODE_CHILD_NOTES_DIR", "CLAUDE_CODE_SESSION_ATTENDED",
    "CLAUDE_CODE_MESSAGING_SOCKET", "CLAUDE_CODE_MESSAGING_TOKEN",
    "CLAUDE_CODE_EXECPATH", "CLAUDE_CODE_STARTER_READS_FOLDER_SETTINGS",
)


def child_env() -> dict[str, str]:
    drop = {v.upper() for v in BILLING_VARS + PARENT_SESSION_VARS}
    env = {k: v for k, v in os.environ.items() if k.upper() not in drop}
    leaked = [k for k in env if k.upper() in {v.upper() for v in BILLING_VARS}]
    if leaked:
        raise SystemExit(f"refusing to run: {leaked} still set in the child environment")
    # Documented for non-interactive runs: removes the built-in subagent types (Explore,
    # general-purpose, ...), so the only subagent left is the project's own.
    env["CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS"] = "1"
    return env


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True,
                          text=True, encoding="utf-8").stdout


def build_command(claude: str, args: argparse.Namespace) -> list[str]:
    cmd = [claude, "-p"]
    if args.prompt is None:
        # Review mode: rules in the system prompt, findings through the schema.
        cmd += [f"Review the diff from base ref {args.base} to head ref {args.head}.",
                "--append-system-prompt-file", str(PROMPT_FILE),
                "--json-schema", json.dumps(json.loads(SCHEMA_FILE.read_text("utf-8")))]
    else:
        # Raw mode (permission-boundary test): same tools and permissions, the caller's
        # prompt, no review instructions and no schema.
        cmd += [args.prompt]
    cmd += ["--output-format", "json",
            "--model", args.model,
            "--permission-mode", "dontAsk",
            "--setting-sources", "project",
            "--strict-mcp-config",
            "--max-turns", str(args.max_turns),
            "--tools", TOOLS,
            "--allowedTools", *ALLOWED,
            "--disallowedTools", *DISALLOWED]
    return cmd


def render(findings: list[dict]) -> str:
    if not findings:
        return "No findings"
    return "\n".join(
        f"[rule {f['rule']}] {f['file']}:{f['line']} | {f['evidence']} | {f['why']}"
        for f in findings)


def evidence_checks(repo: Path, head: str, findings: list[dict]) -> list[bool]:
    """Is each quoted evidence really on the cited line at the head ref?"""
    out = []
    for f in findings:
        try:
            lines = git(repo, "show", f"{head}:{f['file']}").splitlines()
            line = lines[f["line"] - 1].strip()
            quote = f["evidence"].strip()
            out.append(bool(quote) and (quote in line or line in quote) and bool(line))
        except (subprocess.CalledProcessError, IndexError):
            out.append(False)
    return out


def subagent_runs(session_id: str | None) -> list[dict]:
    """Subagent transcripts of the session (the proof that delegation happened)."""
    if not session_id:
        return []
    root = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude") / "projects"
    runs = []
    for meta in sorted(root.glob(f"*/{session_id}/subagents/agent-*.meta.json")):
        transcript = meta.with_name(meta.name.replace(".meta.json", ".jsonl"))
        tool_calls = []
        if transcript.exists():
            for raw in transcript.read_text("utf-8").splitlines():
                try:
                    entry = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if entry.get("type") != "assistant":  # other entry types repeat the calls
                    continue
                msg = entry.get("message") or {}
                content = msg.get("content")
                for block in content if isinstance(content, list) else []:
                    if isinstance(block, dict) and block.get("type") == "tool_use":
                        inp = block.get("input") or {}
                        tool_calls.append({"tool": block.get("name"),
                                           "input": inp.get("command") or inp.get("file_path")
                                           or inp.get("pattern")})
        runs.append({"meta": json.loads(meta.read_text("utf-8")),
                     "transcript": str(transcript), "tool_calls": tool_calls})
    return runs


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("base")
    ap.add_argument("head")
    ap.add_argument("--repo", type=Path, default=Path.cwd(),
                    help="checkout to run in (its .claude/ is the one that is used)")
    ap.add_argument("--out-dir", type=Path, default=HERE / "results")
    ap.add_argument("--label", help="result file name (default: head ref + timestamp)")
    ap.add_argument("--model", default="sonnet")
    ap.add_argument("--max-turns", type=int, default=40)
    ap.add_argument("--timeout", type=int, default=900, help="seconds")
    ap.add_argument("--prompt", help="raw mode: send this prompt instead of the review")
    args = ap.parse_args()

    repo = args.repo.resolve()
    claude = shutil.which("claude")
    if not claude:
        raise SystemExit("claude CLI not found on PATH")
    shas = {r: git(repo, "rev-parse", "--verify", f"{r}^{{commit}}").strip()
            for r in (args.base, args.head)}
    git(repo, "merge-base", args.base, args.head)  # fails on a too-shallow checkout
    changed = git(repo, "diff", "--name-only", f"{args.base}...{args.head}").splitlines()
    touches_plugins = any(f.startswith(PLUGIN_PATHS) for f in changed)

    env = child_env()
    cmd = build_command(claude, args)
    started = time.monotonic()
    proc = subprocess.run(cmd, cwd=repo, env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, encoding="utf-8",
                          timeout=args.timeout)
    wall_ms = int((time.monotonic() - started) * 1000)

    try:
        out = json.loads(proc.stdout)
    except json.JSONDecodeError:
        out = {}
    structured = out.get("structured_output")
    review_mode = args.prompt is None
    findings = structured.get("findings") if isinstance(structured, dict) else None
    ok = proc.returncode == 0 and not out.get("is_error") and (
        findings is not None if review_mode else bool(out))
    delegated = ((out.get("subagent_stats") or {}).get("by_type") or {}).get(RULE1_AGENT, 0)
    error = None
    if review_mode and ok and touches_plugins and not delegated:
        ok, findings = False, None
        error = (f"rule 1 was not checked: the diff touches plugin code but the "
                 f"{RULE1_AGENT} subagent did not run")

    record = {
        "mode": "review" if review_mode else "raw",
        "ok": ok,
        "error": error,
        "touches_plugins": touches_plugins,
        "rule1_delegations": delegated,
        "base": args.base, "head": args.head, "shas": shas,
        "review": render(findings) if findings is not None else None,
        "findings": findings,
        "evidence_on_cited_line": (evidence_checks(repo, args.head, findings)
                                   if findings else []),
        "result_text": out.get("result"),
        "duration_ms": out.get("duration_ms"),
        "duration_api_ms": out.get("duration_api_ms"),
        "wall_ms": wall_ms,
        "num_turns": out.get("num_turns"),
        "usage": out.get("usage"),
        "model_usage": out.get("modelUsage"),
        "total_cost_usd": out.get("total_cost_usd"),
        "permission_denials": out.get("permission_denials"),
        "subagent_stats": out.get("subagent_stats"),
        "subagents": subagent_runs(out.get("session_id")),
        "session_id": out.get("session_id"),
        "exit_code": proc.returncode,
        "command": cmd,
        "billing_vars_in_child_env": [k for k in env if k.upper() in BILLING_VARS],
        "claude_version": subprocess.run([claude, "--version"], capture_output=True,
                                         text=True, env=env).stdout.strip(),
        "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "stderr": proc.stderr[-4000:],
        "raw": out or proc.stdout[-4000:],
    }
    label = args.label or "{}-{}".format(
        args.head.replace("/", "_"), datetime.now().strftime("%Y%m%d-%H%M%S"))
    args.out_dir.mkdir(parents=True, exist_ok=True)
    path = args.out_dir / f"{label}.json"
    path.write_text(json.dumps(record, indent=2, ensure_ascii=False), "utf-8")

    print(record["review"] if findings is not None
          else (error or out.get("result") or proc.stderr))
    print(f"-- saved {path}", file=sys.stderr)
    if not ok:
        return 2
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
