"""PreToolUse hook: refuse a shell command that runs `uv sync` without both extras.

Why: `uv sync` is an exact sync, so without `--extra dev --extra media` it silently
uninstalls pytest and the media stack. The damage shows up later as tests that no longer
run. CLAUDE.md states the rule (Environment and gotchas); this hook enforces it.

A `uv sync` invocation passes when it carries `--extra dev` and `--extra media`, or
`--all-extras`, and does not take either back with `--no-extra`. Each invocation in the
command is judged on its own. `--help` is not a sync.

Failure policy: allow. This hook runs before every shell command, so a broken guard would
stop all shell work. Unreadable input, a command this parser cannot read (an unbalanced
quote, say) and any internal error all exit 0. That is the opposite of
protect_applied_migrations.py, on purpose.

The command is read with a small shell lexer, not a text search, so that a mention of the
words (an echo, a grep, a commit message, a heredoc body) is not mistaken for a run. It is
a guard against a slip, not against a determined caller: see the tests for what it reads.

Protocol (https://code.claude.com/docs/en/hooks): the event arrives as JSON on stdin with
the command in tool_input.command; exit 0 means no decision, exit 2 blocks the call and
stderr is shown to Claude.

Standard library only. A command without the text "sync" costs one interpreter start.
"""

from __future__ import annotations

import json
import sys

REQUIRED = frozenset({"dev", "media"})
FIX = "uv sync --extra dev --extra media"

ALLOW, BLOCK = 0, 2
MAX_NESTING = 5  # bash -c inside bash -c ...

# Words that may stand in front of a command without changing which program runs.
PREFIX_WORDS = frozenset(
    {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "time", "command",
     "exec", "nohup"}
)
SHELLS = frozenset({"bash", "sh", "zsh", "dash"})
# uv's global options that take a separate value; the value is not the subcommand.
UV_VALUE_FLAGS = frozenset(
    {"--directory", "--project", "--config-file", "--cache-dir", "--color",
     "--python-preference", "--python-fetch", "--allow-insecure-host"}
)
HELP_FLAGS = frozenset({"-h", "--help", "-V", "--version"})
# Stands for the unknown output of a command substitution inside a word.
SUBSTITUTION = "\0"


class _Lexer:
    """Splits shell text into simple commands, each a list of unquoted words.

    Handles quotes, escapes, comments, the operators that separate commands, command
    substitution (its commands really run, so they are collected too) and heredoc bodies
    (data, so they are skipped). Raises ValueError on an unterminated quote.
    """

    def __init__(self, text: str) -> None:
        self.s = text
        self.i = 0
        self.commands: list[list[str]] = []
        self.heredocs: list[tuple[str, bool]] = []  # (delimiter, strip leading tabs)

    def run(self) -> list[list[str]]:
        self._commands_until(None)
        return self.commands

    def _commands_until(self, closer: str | None) -> None:
        s, n = self.s, len(self.s)
        words: list[str] = []
        word: list[str] | None = None
        depth = 0  # open "(" of subshells inside this level

        def end_word() -> None:
            nonlocal word
            if word is not None:
                words.append("".join(word))
                word = None

        def end_command() -> None:
            nonlocal words
            end_word()
            if words:
                self.commands.append(words)
                words = []

        def add(text: str) -> None:
            nonlocal word
            if word is None:
                word = []
            word.append(text)

        while self.i < n:
            c = s[self.i]
            if c == closer and not (c == ")" and depth):
                self.i += 1
                end_command()
                return
            if c == "\\":
                if self.i + 1 < n and s[self.i + 1] == "\n":
                    self.i += 2  # line continuation
                else:
                    add(s[self.i + 1 : self.i + 2])
                    self.i += 2
            elif c == "'":
                end = s.find("'", self.i + 1)
                if end < 0:
                    raise ValueError("unterminated single quote")
                add(s[self.i + 1 : end])
                self.i = end + 1
            elif c == '"':
                add(self._double_quoted())
            elif c == "$" and s[self.i + 1 : self.i + 2] == "(":
                self.i += 2
                self._commands_until(")")
                add(SUBSTITUTION)
            elif c == "$" and s[self.i + 1 : self.i + 2] == "'":
                add(self._ansi_quoted())
            elif c == "`":
                self.i += 1
                self._commands_until("`")
                add(SUBSTITUTION)
            elif c == "#" and word is None:
                end = s.find("\n", self.i)
                self.i = n if end < 0 else end
            elif c == "\n":
                self.i += 1
                end_command()
                self._skip_heredoc_bodies()
            elif c in " \t\r":
                self.i += 1
                end_word()
            elif c in ";|()":
                if c == "(":
                    depth += 1
                elif c == ")" and depth:
                    depth -= 1
                self.i += 1
                end_command()
            elif c == "&":
                # `2>&1` and `&>file` are redirections, not the end of a command.
                redirect = (self.i and s[self.i - 1] in "<>") or s[self.i + 1 : self.i + 2] == ">"
                self.i += 1
                if redirect:
                    add("&")
                else:
                    end_command()
            elif c == "<" and s.startswith("<<", self.i) and not s.startswith("<<<", self.i):
                end_word()
                self._heredoc_start()
            else:
                add(c)
                self.i += 1
        end_command()

    def _double_quoted(self) -> str:
        s, n = self.s, len(self.s)
        self.i += 1
        out: list[str] = []
        while self.i < n:
            c = s[self.i]
            if c == '"':
                self.i += 1
                return "".join(out)
            if c == "\\":
                out.append(s[self.i + 1 : self.i + 2])
                self.i += 2
            elif c == "$" and s[self.i + 1 : self.i + 2] == "(":
                self.i += 2
                self._commands_until(")")
                out.append(SUBSTITUTION)
            elif c == "`":
                self.i += 1
                self._commands_until("`")
                out.append(SUBSTITUTION)
            else:
                out.append(c)
                self.i += 1
        raise ValueError("unterminated double quote")

    def _ansi_quoted(self) -> str:
        s, n = self.s, len(self.s)
        self.i += 2
        start = self.i
        while self.i < n:
            if s[self.i] == "\\":
                self.i += 2
            elif s[self.i] == "'":
                self.i += 1
                return s[start : self.i - 1]
            else:
                self.i += 1
        raise ValueError("unterminated $'...' quote")

    def _heredoc_start(self) -> None:
        s, n = self.s, len(self.s)
        self.i += 2
        strip_tabs = s[self.i : self.i + 1] == "-"
        if strip_tabs:
            self.i += 1
        while self.i < n and s[self.i] in " \t":
            self.i += 1
        delimiter: list[str] = []
        while self.i < n and s[self.i] not in " \t\r\n;|&()<>":
            if s[self.i] not in "'\"\\":
                delimiter.append(s[self.i])
            self.i += 1
        if delimiter:
            self.heredocs.append(("".join(delimiter), strip_tabs))

    def _skip_heredoc_bodies(self) -> None:
        s, n = self.s, len(self.s)
        while self.heredocs:
            delimiter, strip_tabs = self.heredocs.pop(0)
            while self.i < n:
                end = s.find("\n", self.i)
                end = n if end < 0 else end
                line = s[self.i : end].rstrip("\r")
                self.i = min(end + 1, n)
                if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                    break


def _base(word: str) -> str:
    """Program name without directory or .exe, casefolded (Windows file names)."""
    name = word.replace("\\", "/").rsplit("/", 1)[-1].casefold()
    return name.removesuffix(".exe")


def _is_assignment(word: str) -> bool:
    name, sep, _ = word.partition("=")
    name = name.removesuffix("+")
    return bool(sep) and name.replace("_", "a").isalnum() and not name[0].isdigit()


def _strip_prefix(words: list[str]) -> list[str]:
    """Drop `VAR=x`, `env ...`, `time`, `then` and the like in front of the program."""
    i, n = 0, len(words)
    while i < n:
        word = words[i]
        if word in PREFIX_WORDS or _is_assignment(word):
            i += 1
        elif _base(word) == "env":
            i += 1
            while i < n:
                word = words[i]
                if word in ("-u", "--unset", "-C", "--chdir"):
                    i += 2
                elif word.startswith("-") or _is_assignment(word):
                    i += 1
                else:
                    break
        else:
            break
    return words[i:]


def _is_python(name: str) -> bool:
    return name == "py" or (name.startswith("python") and not name[6:].strip("0123456789."))


def _module_uv_args(args: list[str]) -> list[str] | None:
    """Arguments after `-m uv` in a python command line, or None."""
    for i, arg in enumerate(args):
        if arg == "-m":
            return args[i + 2 :] if args[i + 1 : i + 2] == ["uv"] else None
        if not arg.startswith("-"):
            return None
    return None


def _sync_ok(args: list[str]) -> bool:
    """True when these uv arguments are not a sync, or are a sync with both extras."""
    i, n = 0, len(args)
    while i < n and args[i].startswith("-"):
        if args[i] in HELP_FLAGS:
            return True
        i += 2 if args[i] in UV_VALUE_FLAGS else 1
    if i >= n or args[i] != "sync":
        return True

    extras: set[str] = set()
    excluded: set[str] = set()
    all_extras = False
    i += 1
    while i < n:
        arg = args[i]
        i += 1
        if arg in HELP_FLAGS:
            return True
        if arg == "--all-extras":
            all_extras = True
            continue
        flag, sep, value = arg.partition("=")
        if flag not in ("--extra", "--no-extra"):
            continue
        if not sep:
            if i >= n:
                break
            value = args[i]
            i += 1
        (extras if flag == "--extra" else excluded).add(value.casefold())
    return not (REQUIRED & excluded) and (all_extras or REQUIRED <= extras)


def find_violations(command: str, nesting: int = 0) -> list[str]:
    """Every `uv sync` invocation in `command` that lacks the extras, as text."""
    if nesting > MAX_NESTING or "sync" not in command:
        return []
    bad: list[str] = []
    for words in _Lexer(command).run():
        words = _strip_prefix(words)
        if not words:
            continue
        name, args = _base(words[0]), words[1:]
        if name in SHELLS:
            # bash -c '<script>': the script is a command line of its own.
            for i, arg in enumerate(args):
                if arg.startswith("-") and not arg.startswith("--") and "c" in arg:
                    bad += find_violations(" ".join(args[i + 1 : i + 2]), nesting + 1)
                    break
            continue
        if name == "eval":
            bad += find_violations(" ".join(args), nesting + 1)
            continue
        if _is_python(name):
            module_args = _module_uv_args(args)
            if module_args is None:
                continue
            args = module_args
        elif name != "uv":
            continue
        if not _sync_ok(args):
            bad.append(" ".join(words).replace(SUBSTITUTION, "$(...)"))
    return bad


def main() -> int:
    try:
        event = json.loads(sys.stdin.buffer.read().decode("utf-8", errors="replace"))
        command = event["tool_input"]["command"]
        if not isinstance(command, str):
            return ALLOW
        bad = find_violations(command)
    except Exception:  # noqa: BLE001 - failure policy: never block on our own error
        return ALLOW
    if not bad:
        return ALLOW
    found = "\n".join(f"    {text}" for text in bad)
    print(
        "Blocked: `uv sync` without both extras:\n"
        f"{found}\n"
        "A sync without them uninstalls pytest and the media stack (CLAUDE.md, Environment "
        "and gotchas). Run this instead:\n"
        f"    {FIX}\n"
        "Other flags (--frozen, --locked, more extras) may stay, and the rest of the command "
        "can be kept as it was. If the user really wants a sync without the extras, stop and "
        "ask them; do not use another tool or wrapper to get around this hook.",
        file=sys.stderr,
    )
    return BLOCK


if __name__ == "__main__":
    sys.exit(main())
