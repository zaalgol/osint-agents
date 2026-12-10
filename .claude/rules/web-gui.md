---
paths:
  - "web/**"
  - "src/osint/ui/**"
---

## Web GUI (`web/` + `src/osint/ui/`)

**Frontend** (`web/`):

- npm versions are pinned exactly, to releases at least 14 days old. The build output is
  committed to `src/osint/ui/static`.
- `ToastProvider` must stay inside `BrowserRouter`, because toasts render `<Link>`.

**Backend** (`ui/app.py`):

- A Starlette JSON API under `/api/...`.
- Every non-API path serves the SPA, with a per-server CSRF token injected into
  `<meta name="csrf">`.
- Writes require that token and a localhost `Origin`.
- It binds to 127.0.0.1, with a strict CSP.
- Captured pages are served inert.

**Jobs** (`ui/jobs.py`). Long actions run as `python -m osint <args>` subprocesses.

- Actions are a whitelist (`build_args`). Arguments are passed as a list, with no shell.
- Logs and the index are in `data/ui-jobs/`.
- One queue-processing job at a time, whichever the investigation (the machine-wide
  runner lock; a terminal run counts too); Claude jobs don't block.
- **Cancel:**
  1. The GUI writes `<id>.stop`.
  2. `__main__.py` watches `OSINT_STOP_FILE` and raises SIGINT, which pauses the job
     like Ctrl+C.
  3. After 90 s, `taskkill /T /F` kills the process tree. The venv launcher has a child
     process, and Ctrl+Break can't reach processes without a console.
- After a GUI restart, running jobs show as `lost`.

**Adding a GUI action:**

1. Add a case to `build_args` in `ui/jobs.py`.
2. Add a button using `JobButton` or `useStartJob`.
3. If it needs a new read endpoint, add it in `ui/app.py`, then rebuild.
