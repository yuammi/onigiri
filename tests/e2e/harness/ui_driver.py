"""Playwright Chromium + Ephemeral Vite Server + Full-Stack Tauri v2 / `tauri-specta` Bridge.

Drives `apps/desktop` strictly as an opaque-box browser client (`1280x900`, `DISPLAY=:99`)
wired transparently via `window.__TAURI_INTERNALS__` to a real compiled `cfm-cli session`.
"""

from __future__ import annotations

import collections
import os
import re
import shutil
import signal
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from harness._bootstrap import ensure_playwright_importable
from harness.cli_client import CfmCliSession, REPO_ROOT
from mocks._net import unused_local_port


def resolve_desktop_dir(override: str | Path | None = None) -> Path:
    """Resolve `apps/desktop` directory and fail loudly if missing (NEVER skip)."""
    if override is not None and str(override).strip():
        d = Path(override)
    elif os.environ.get("CFM_DESKTOP_DIR"):
        d = Path(os.environ["CFM_DESKTOP_DIR"])
    else:
        d = REPO_ROOT / "apps" / "desktop"
    pkg_json = d / "package.json"
    if not pkg_json.is_file():
        raise AssertionError(
            f"Desktop frontend not found at {d} (missing {pkg_json}). "
            "Build/scaffold apps/desktop or pass --desktop-dir / CFM_DESKTOP_DIR."
        )
    return d.resolve()


class ViteServer:
    """Ephemeral-port Vite preview/dev launcher bound strictly to 127.0.0.1."""

    def __init__(
        self,
        desktop_dir: Path | None = None,
        *,
        mode: str | None = None,
        startup_timeout: float = 25.0,
    ) -> None:
        self.desktop_dir = resolve_desktop_dir(desktop_dir)
        if mode in ("preview", "dev"):
            self.mode = mode
        else:
            self.mode = "preview" if (self.desktop_dir / "dist" / "index.html").is_file() else "dev"
        self.startup_timeout = float(startup_timeout)
        self.host = "127.0.0.1"
        self.port = 0
        self._proc: subprocess.Popen[str] | None = None
        self._logs: collections.deque[str] = collections.deque(maxlen=300)
        self._log_lock = threading.Lock()
        self._threads: list[threading.Thread] = []

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def recent_logs(self) -> str:
        with self._log_lock:
            return "\n".join(self._logs)

    def start(self) -> "ViteServer":
        if self._proc is not None:
            return self
        self.port = unused_local_port()
        pnpm_path = shutil.which("pnpm")
        if not pnpm_path:
            raise AssertionError("pnpm executable not found on PATH; cannot start ViteServer.")
        pnpm_cmd = [pnpm_path]
        if os.name != "nt":
            resolved_pnpm = Path(pnpm_path).resolve()
            if resolved_pnpm.is_file():
                with resolved_pnpm.open("rb") as fh:
                    magic = fh.read(4)
                if not magic.startswith((b"\x7fELF", b"#!")):
                    pnpm_cmd = ["/bin/sh", pnpm_path]

        if self.mode == "preview":
            cmd = [
                *pnpm_cmd,
                "--dir",
                str(self.desktop_dir),
                "exec",
                "vite",
                "preview",
                "--host",
                self.host,
                "--port",
                str(self.port),
                "--strictPort",
            ]
        else:
            cmd = [
                *pnpm_cmd,
                "--dir",
                str(self.desktop_dir),
                "exec",
                "vite",
                "--host",
                self.host,
                "--port",
                str(self.port),
                "--strictPort",
            ]

        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            start_new_session=True,
        )

        def _drain(stream: Any, label: str) -> None:
            try:
                for line in stream:
                    with self._log_lock:
                        self._logs.append(f"[{label}] {line.rstrip()}")
            except Exception:
                pass

        assert self._proc.stdout is not None and self._proc.stderr is not None
        for stream, label in ((self._proc.stdout, "out"), (self._proc.stderr, "err")):
            t = threading.Thread(target=_drain, args=(stream, label), daemon=True)
            t.start()
            self._threads.append(t)

        deadline = time.monotonic() + self.startup_timeout
        last_err: Exception | None = None
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                raise AssertionError(
                    f"Vite ({self.mode}) exited prematurely with code {self._proc.returncode}.\n"
                    f"Logs:\n{self.recent_logs}"
                )
            try:
                req = urllib.request.Request(self.base_url + "/", method="GET")
                with urllib.request.urlopen(req, timeout=1.0) as resp:
                    if 200 <= resp.status < 400:
                        return self
            except Exception as exc:
                last_err = exc
            time.sleep(0.1)

        self.stop()
        raise TimeoutError(
            f"Vite ({self.mode}) did not become ready at {self.base_url} within {self.startup_timeout}s "
            f"(last_err={last_err!r}).\nLogs:\n{self.recent_logs}"
        )

    def stop(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=4.0)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
        for s in (proc.stdout, proc.stderr):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        for t in self._threads:
            if t.is_alive():
                t.join(timeout=1.5)
        self._threads.clear()

    def __enter__(self) -> "ViteServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


# Exact Tauri v2 + tauri-specta@2.0.0-rc.29 browser init script.
# CRITICAL: Rejects with plain AppError object (`Promise.reject(envelope.error)`),
# NEVER `new Error(...)`, so tauri-specta's `if (e instanceof Error) throw e;` returns
# `{ status: "error", error: appError }` cleanly!
_TAURI_BRIDGE_INIT_SCRIPT = r"""
(() => {
  const callbacks = new Map();
  const listenersByEvent = new Map();

  function allocId() {
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    let id = arr[0] || 1;
    while (callbacks.has(id)) id = (id + 1) >>> 0;
    return id;
  }

  function toSnakeCaseTopLevel(args) {
    if (!args || typeof args !== "object" || Array.isArray(args)) {
      return {};
    }
    const out = {};
    for (const [k, v] of Object.entries(args)) {
      const snake = k.replace(/([A-Z])/g, "_$1").toLowerCase();
      out[snake] = v;
    }
    return out;
  }

  window.isTauri = true;

  window.__TAURI_EVENT_PLUGIN_INTERNALS__ = {
    unregisterListener(event, eventId) {
      const set = listenersByEvent.get(event);
      if (set) {
        set.delete(eventId);
        if (set.size === 0) listenersByEvent.delete(event);
      }
      callbacks.delete(eventId);
    },
  };

  window.__CFM_DISPATCH_EVENT__ = function (event, payload) {
    const set = listenersByEvent.get(event);
    if (!set) return 0;
    let count = 0;
    for (const handlerId of Array.from(set)) {
      const cb = callbacks.get(handlerId);
      if (cb) {
        try {
          cb({ event, id: handlerId, payload });
          count += 1;
        } catch (err) {
          console.error("CFM event listener error", event, err);
        }
      }
    }
    return count;
  };

  window.__TAURI_INTERNALS__ = {
    metadata: {
      currentWindow: { label: "main" },
      currentWebview: { windowLabel: "main", label: "main" },
    },
    callbacks,
    transformCallback(callback, once = false) {
      const id = allocId();
      callbacks.set(id, (data) => {
        if (once) callbacks.delete(id);
        return callback && callback(data);
      });
      return id;
    },
    unregisterCallback(id) {
      callbacks.delete(id);
    },
    runCallback(id, data) {
      const cb = callbacks.get(id);
      if (cb) cb(data);
    },
    convertFileSrc(filePath, protocol = "asset") {
      return `${protocol}://localhost/${encodeURIComponent(String(filePath || ""))}`;
    },
    async invoke(cmd, args = {}, _options = {}) {
      // 1. Event plugin
      if (cmd === "plugin:event|listen") {
        const event = args.event;
        const handlerId = args.handler;
        if (!listenersByEvent.has(event)) listenersByEvent.set(event, new Set());
        listenersByEvent.get(event).add(handlerId);
        return handlerId;
      }
      if (cmd === "plugin:event|unlisten") {
        window.__TAURI_EVENT_PLUGIN_INTERNALS__.unregisterListener(args.event, args.eventId);
        return null;
      }
      if (cmd === "plugin:event|emit" || cmd === "plugin:event|emit_to") {
        window.__CFM_DISPATCH_EVENT__(args.event, args.payload);
        return null;
      }

      // 2. Clipboard plugin
      if (cmd === "plugin:clipboard-manager|write_text") {
        const text = typeof args === "string" ? args : (args.text ?? "");
        return await window.__cfm_e2e_plugin("clipboard_write", { text: String(text) });
      }
      if (cmd === "plugin:clipboard-manager|read_text") {
        return await window.__cfm_e2e_plugin("clipboard_read", {});
      }

      // 3. Dialog plugin
      if (cmd === "plugin:dialog|open") {
        return await window.__cfm_e2e_plugin("dialog_open", args || {});
      }
      if (cmd === "plugin:dialog|save") {
        return await window.__cfm_e2e_plugin("dialog_save", args || {});
      }

      // 4. Opener plugin
      if (cmd.startsWith("plugin:opener|")) {
        return await window.__cfm_e2e_plugin("opener", { cmd, args: args || {} });
      }

      // 5. Window / App metadata plugins
      if (cmd === "plugin:window|close" || cmd === "plugin:window|destroy") {
        return await window.__cfm_e2e_plugin("window_close", { cmd });
      }
      if (cmd === "plugin:app|version") return "1.0.0-beta.1";
      if (cmd === "plugin:app|name") return "Onigiri";

      // 6. Real Rust backend commands via Python bridge -> cfm-cli session
      const normalized = toSnakeCaseTopLevel(args);
      const envelope = await window.__cfm_e2e_invoke(cmd, normalized);
      if (envelope && Array.isArray(envelope.events)) {
        for (const ev of envelope.events) {
          const evName = ev.event || ev.name;
          if (evName) {
            window.__CFM_DISPATCH_EVENT__(evName, ev.payload);
          }
        }
      }
      if (!envelope || !envelope.ok) {
        // CRITICAL: reject with plain JSON AppError (NOT `new Error(...)`) for tauri-specta!
        return Promise.reject((envelope && envelope.error) || { code: "INTERNAL_ERROR", params: { detail: "bridge_error" } });
      }
      return envelope.data;
    },
  };
})();
"""


def _is_loopback_url(url: str, allowed_hosts: set[str]) -> bool:
    if url.startswith(("data:", "blob:", "about:", "asset:", "chrome:")):
        return True
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    return host in allowed_hosts


# Single-`(req)` IPC commands where `tauri-specta` wraps `{ req: {...} }` while
# `cfm-cli` accepts flat `{...}` args (matching all Tier 1–4 CLI tests).
_SINGLE_REQ_COMMANDS = frozenset(
    {
        "create_profile",
        "upsert_group",
        "upsert_tag",
        "upsert_proxy",
        "upsert_profile_account",
    }
)


class UiSession:
    """Playwright Chromium session (`1280x900`, `DISPLAY=:99`) with Tauri IPC bridge & strict guards."""

    def __init__(
        self,
        *,
        headed: bool = False,
        locale: str = "en-US",
        viewport: dict[str, int] | None = None,
        block_external_network: bool = True,
    ) -> None:
        self.headed = bool(headed)
        self.locale = locale
        self.viewport = dict(viewport or {"width": 1280, "height": 900})
        self.block_external_network = block_external_network

        self._pw_cm: Any = None
        self._pw: Any = None
        self._browser: Any = None
        self._context: Any = None
        self.page: Any = None

        self._cfm_session: CfmCliSession | None = None
        self._custom_invoke_handler: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None
        self._bridge_installed = False

        # Observability & plugin recorders
        self.console_errors: list[str] = []
        self.page_errors: list[str] = []
        self.request_failures: list[dict[str, str]] = []
        self.outbound_requests: list[str] = []
        self.external_requests_blocked: list[str] = []
        self.clipboard_writes: list[str] = []
        self.opener_calls: list[dict[str, Any]] = []
        self.ipc_calls: list[dict[str, Any]] = []
        self.window_close_calls: int = 0
        self._dialog_open_queue: collections.deque[str | list[str] | None] = collections.deque()
        self._dialog_save_queue: collections.deque[str | None] = collections.deque()

    def queue_dialog_open(self, path: str | Path | list[str] | None) -> None:
        val: str | list[str] | None = str(path) if isinstance(path, Path) else path
        self._dialog_open_queue.append(val)

    def queue_dialog_save(self, path: str | Path | None) -> None:
        val: str | None = str(path) if isinstance(path, Path) else path
        self._dialog_save_queue.append(val)

    def start(self) -> "UiSession":
        ensure_playwright_importable()
        from playwright.sync_api import sync_playwright

        if not os.environ.get("DISPLAY"):
            os.environ["DISPLAY"] = ":99"
        if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH") and Path("/opt/ms-playwright").is_dir():
            os.environ["PLAYWRIGHT_BROWSERS_PATH"] = "/opt/ms-playwright"

        self._pw_cm = sync_playwright()
        self._pw = self._pw_cm.__enter__()
        self._browser = self._pw.chromium.launch(
            headless=not self.headed,
            args=["--no-sandbox", "--disable-dev-shm-usage"],
        )
        self._context = self._browser.new_context(
            viewport=self.viewport,
            locale=self.locale,
            permissions=["clipboard-read", "clipboard-write"],
        )
        self.page = self._context.new_page()

        # Observability hooks
        self.page.on(
            "console",
            lambda msg: self.console_errors.append(msg.text) if msg.type == "error" else None,
        )
        self.page.on("pageerror", lambda err: self.page_errors.append(str(err)))
        self._context.on(
            "requestfailed",
            lambda req: self.request_failures.append({"url": req.url, "failure": str(req.failure)}),
        )
        self._context.on("request", lambda req: self.outbound_requests.append(req.url))

        if self.block_external_network:
            allowed = {"127.0.0.1", "localhost", "::1"}

            def _route_guard(route: Any) -> None:
                url = route.request.url
                if _is_loopback_url(url, allowed):
                    route.continue_()
                else:
                    self.external_requests_blocked.append(url)
                    route.abort("blockedbyclient")

            self._context.route("**/*", _route_guard)

        return self

    def _install_tauri_bridge(self) -> None:
        if self._bridge_installed:
            return
        assert self.page is not None

        def _handle_plugin(kind: str, payload: dict[str, Any]) -> Any:
            if kind == "clipboard_write":
                text = str(payload.get("text", ""))
                self.clipboard_writes.append(text)
                return None
            if kind == "clipboard_read":
                return self.clipboard_writes[-1] if self.clipboard_writes else ""
            if kind == "dialog_open":
                return self._dialog_open_queue.popleft() if self._dialog_open_queue else None
            if kind == "dialog_save":
                return self._dialog_save_queue.popleft() if self._dialog_save_queue else None
            if kind == "opener":
                self.opener_calls.append(dict(payload))
                return None
            if kind == "window_close":
                self.window_close_calls += 1
                return None
            return None

        def _handle_invoke(cmd: str, args: dict[str, Any]) -> dict[str, Any]:
            forwarded_args = args
            if (
                cmd in _SINGLE_REQ_COMMANDS
                and isinstance(args, dict)
                and set(args.keys()) == {"req"}
                and isinstance(args["req"], dict)
            ):
                forwarded_args = args["req"]
            self.ipc_calls.append({"cmd": cmd, "args": forwarded_args})
            if self._custom_invoke_handler is not None:
                return self._custom_invoke_handler(cmd, forwarded_args)
            if self._cfm_session is None:
                return {
                    "ok": False,
                    "error": {"code": "INTERNAL_ERROR", "params": {"detail": "no_cfm_session_attached"}},
                }
            resp = self._cfm_session.call_raw(cmd, forwarded_args)
            # Piggyback any pending backend events right back to the browser
            events: list[dict[str, Any]] = []
            try:
                events = self._cfm_session.poll_events(timeout=3.0)
            except Exception:
                events = []
            if resp.ok:
                return {"ok": True, "data": resp.data, "events": events}
            assert resp.error is not None
            return {
                "ok": False,
                "error": {"code": resp.error.code, "params": resp.error.params},
                "events": events,
            }

        self.page.expose_function("__cfm_e2e_plugin", _handle_plugin)
        self.page.expose_function("__cfm_e2e_invoke", _handle_invoke)
        self.page.add_init_script(_TAURI_BRIDGE_INIT_SCRIPT)
        self._bridge_installed = True

    def attach_cfm_session(self, session: CfmCliSession) -> "UiSession":
        """Bridge `window.__TAURI_INTERNALS__.invoke` directly to a live `cfm-cli session`."""
        self._cfm_session = session
        self._custom_invoke_handler = None
        self._install_tauri_bridge()
        return self

    def attach_mock_ipc(self, handler: Callable[[str, dict[str, Any]], dict[str, Any]]) -> "UiSession":
        """Attach a custom Python IPC handler (used by standalone `--selftest` bridge tests)."""
        self._custom_invoke_handler = handler
        self._cfm_session = None
        self._install_tauri_bridge()
        return self

    def goto(self, url: str, *, wait_until: str = "domcontentloaded") -> None:
        assert self.page is not None
        self.page.goto(url, wait_until=wait_until, timeout=20000)

    def flush_events(self) -> list[dict[str, Any]]:
        """Pump pending backend events from `cfm-cli session` into registered JS Tauri listeners."""
        if self._cfm_session is None or self.page is None:
            return []
        events = self._cfm_session.poll_events(timeout=5.0)
        for ev in events:
            ev_name = ev.get("event") or ev.get("name")
            if ev_name:
                self.emit_window_event(ev_name, ev.get("payload"))
        return events

    def emit_window_event(self, event_name: str, payload: Any) -> int:
        """Directly dispatch a Tauri event into the page (e.g. `onigiri://app-close-requested`)."""
        assert self.page is not None
        return int(
            self.page.evaluate(
                "([ev, pl]) => window.__CFM_DISPATCH_EVENT__ ? window.__CFM_DISPATCH_EVENT__(ev, pl) : 0",
                [event_name, payload],
            )
        )

    def computed_style(self, selector: str, prop: str) -> str:
        """Read `getComputedStyle(document.querySelector(selector))[prop]`."""
        assert self.page is not None
        return str(
            self.page.evaluate(
                """([sel, p]) => {
                    const el = document.querySelector(sel);
                    if (!el) return "";
                    const cs = window.getComputedStyle(el);
                    return cs.getPropertyValue(p) || cs[p] || "";
                }""",
                [selector, prop],
            )
        )

    def read_clipboard_last(self) -> str:
        """Return latest clipboard value written either via Tauri plugin or browser Clipboard API."""
        if self.clipboard_writes:
            return self.clipboard_writes[-1]
        if self.page is not None:
            try:
                return str(self.page.evaluate("() => navigator.clipboard.readText()"))
            except Exception:
                return ""
        return ""

    def assert_no_external_requests(self, allowed_hosts: set[str] | None = None) -> None:
        allowed = allowed_hosts or {"127.0.0.1", "localhost", "::1"}
        offending = [u for u in self.outbound_requests if not _is_loopback_url(u, allowed)]
        if offending or self.external_requests_blocked:
            raise AssertionError(
                f"ZERO-TELEMETRY VIOLATION: Non-loopback outbound requests detected!\n"
                f"offending={offending!r}\nblocked={self.external_requests_blocked!r}"
            )

    def assert_clean(self) -> None:
        if self.console_errors:
            raise AssertionError(f"Console errors observed in UI: {self.console_errors!r}")
        if self.page_errors:
            raise AssertionError(f"Uncaught page errors observed in UI: {self.page_errors!r}")
        self.assert_no_external_requests()

    def close(self) -> None:
        for obj, meth in (
            (self.page, "close"),
            (self._context, "close"),
            (self._browser, "close"),
        ):
            if obj is not None:
                try:
                    getattr(obj, meth)()
                except Exception:
                    pass
        self.page = None
        self._context = None
        self._browser = None
        if self._pw_cm is not None:
            try:
                self._pw_cm.__exit__(None, None, None)
            except Exception:
                pass
            self._pw_cm = None
            self._pw = None

    def __enter__(self) -> "UiSession":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


# Regex matching leaked raw i18n keys in visible UI text
RAW_I18N_KEY_RE = re.compile(
    r"\b(?:nav|common|errors|profiles|proxies|extensions|trash|settings|vault|kernels|cookies|drawer|modals)\.[a-zA-Z0-9_.]+\b"
)
