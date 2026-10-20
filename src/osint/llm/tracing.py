"""Optional LLM tracing to Langfuse: every local-model call and every Claude job.

Why it is opt-in and metadata-only by default: prompts here carry collected extremist
content and the investigation focus. So:
  * tracing is off unless ``tracing.enabled`` is set
  * only model, token counts, latency, cost and errors are sent unless
    ``tracing.capture_content`` is on
  * a non-loopback Langfuse host is refused unless ``tracing.allow_remote`` is set,
    because then investigation data would leave the machine (and bypass the network
    profile, which only covers traffic to targets)
  * without the `observability` extra or without keys, tracing is a no-op

Tracing must never break or slow down an investigation: every SDK call is wrapped, and
failures are logged at debug level only.

Grouping: local-model calls made for one queue task share a trace (seeded by the task id),
and each Claude job is its own trace, so a slow or failing task can be opened as one unit.
"""

from __future__ import annotations

import atexit
import ipaddress
import logging
import os
from typing import Any
from urllib.parse import urlsplit

log = logging.getLogger(__name__)


class Observation:
    """The handle a traced call finishes. A no-op when tracing is off."""

    def __init__(self, handle: Any = None, capture_content: bool = False):
        self._handle = handle
        self._capture = capture_content

    def finish(self, *, output: Any = None, usage: dict[str, int | None] | None = None,
               cost_usd: float | None = None, error: BaseException | str | None = None,
               warning: str | None = None) -> None:
        if self._handle is None:
            return
        handle, self._handle = self._handle, None     # finish at most once
        try:
            kw: dict[str, Any] = {}
            if self._capture and output is not None:
                kw["output"] = output
            if usage:
                kw["usage_details"] = {k: int(v) for k, v in usage.items() if v is not None}
            if cost_usd is not None:
                kw["cost_details"] = {"total": float(cost_usd)}
            if error is not None:
                kw.update(level="ERROR", status_message=str(error)[:500])
            elif warning:
                kw.update(level="WARNING", status_message=warning[:500])
            handle.update(**kw)
            handle.end()
        except Exception:  # tracing never breaks the call it observes
            log.debug("tracing: could not finish an observation", exc_info=True)


class Tracer:
    """No-op tracer, used whenever tracing is off or not configured."""

    enabled = False
    capture_content = False

    def generation(self, name: str, *, model: str, input: Any = None,
                   metadata: dict[str, Any] | None = None, group: str | None = None,
                   model_parameters: dict[str, Any] | None = None) -> Observation:
        return Observation()

    def flush(self) -> None:
        return None


class LangfuseTracer(Tracer):
    enabled = True

    def __init__(self, client: Any, capture_content: bool = False):
        self.client = client
        self.capture_content = capture_content

    def generation(self, name: str, *, model: str, input: Any = None,
                   metadata: dict[str, Any] | None = None, group: str | None = None,
                   model_parameters: dict[str, Any] | None = None) -> Observation:
        try:
            kw: dict[str, Any] = {"name": name, "as_type": "generation", "model": model,
                                  "metadata": {k: v for k, v in (metadata or {}).items()
                                               if v is not None}}
            if model_parameters:
                kw["model_parameters"] = {k: v for k, v in model_parameters.items()
                                          if v is not None}
            if self.capture_content and input is not None:
                kw["input"] = input
            if group:
                kw["trace_context"] = {"trace_id": self.client.create_trace_id(seed=group)}
            return Observation(self.client.start_observation(**kw), self.capture_content)
        except Exception:  # tracing never breaks the call it observes
            log.debug("tracing: could not start an observation", exc_info=True)
            return Observation()

    def flush(self) -> None:
        try:
            self.client.flush()
        except Exception:  # tracing never breaks the call it observes
            log.debug("tracing: flush failed", exc_info=True)


def is_loopback(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _keys(cfg: Any) -> tuple[str | None, str | None]:
    return (cfg.public_key or os.environ.get("LANGFUSE_PUBLIC_KEY"),
            cfg.secret_key or os.environ.get("LANGFUSE_SECRET_KEY"))


def problem(cfg: Any) -> str | None:
    """Why enabled tracing can't run, or None when it can."""
    if not is_loopback(cfg.host) and not cfg.allow_remote:
        return (f"{cfg.host} is not a loopback host (set tracing.allow_remote to send "
                "investigation data there)")
    if not all(_keys(cfg)):
        return "no Langfuse keys (OSINT_TRACING__PUBLIC_KEY / OSINT_TRACING__SECRET_KEY in .env)"
    try:
        import langfuse  # noqa: F401
    except ImportError:
        return "the Langfuse SDK is missing (uv sync --extra observability)"
    return None


def build_tracer(cfg: Any) -> Tracer:
    """A Langfuse tracer from `tracing` settings, or a no-op tracer with the reason logged."""
    if not cfg.enabled:
        return Tracer()
    reason = problem(cfg)
    if reason:
        log.warning("tracing disabled: %s", reason)
        return Tracer()
    from langfuse import Langfuse

    public, secret = _keys(cfg)
    client = Langfuse(public_key=public, secret_key=secret, host=cfg.host)
    atexit.register(client.flush)        # CLI runs are short-lived: send what is buffered
    return LangfuseTracer(client, capture_content=cfg.capture_content)


_tracer: Tracer | None = None


def get_tracer() -> Tracer:
    global _tracer
    if _tracer is None:
        from osint.core.config import get_settings

        try:
            _tracer = build_tracer(get_settings().tracing)
        except Exception:  # a broken tracing setup must not stop a run
            log.warning("tracing disabled: could not set it up", exc_info=True)
            _tracer = Tracer()
    return _tracer


def set_tracer(tracer: Tracer | None) -> None:
    """Replace the process tracer (tests); None rebuilds it from settings on next use."""
    global _tracer
    _tracer = tracer


def describe(cfg: Any) -> str:
    """One line for `osint doctor`."""
    if not cfg.enabled:
        return "off (optional: Langfuse, see README)"
    reason = problem(cfg)
    if reason:
        raise RuntimeError(f"enabled but inactive: {reason}")
    content = "with prompts and outputs" if cfg.capture_content else "metadata only"
    return f"Langfuse at {cfg.host}, {content}"
