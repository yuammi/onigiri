"""Opaque-box driver for the compiled `cfm-cli` binary (one-shot `exec` and persistent `session`).

100% Python 3.12 stdlib. Enforces:
  - Fail-loud AssertionError (NEVER skip) if `cfm-cli` binary is absent/non-executable.
  - Strict environment hygiene (strips inherited CFM_*, *_PROXY, CAMOU_CONFIG*, CAMOU_PREFS*;
    forces DBUS_SESSION_BUS_ADDRESS="" and isolated XDG_DATA_HOME).
  - Strict F004 structured AppError contract validation (`{"code": str, "params": dict}`).
  - Deadlock-free threaded stdout/stderr JSON-Lines reading and zero-zombie process-group teardown.
"""

from __future__ import annotations

import collections
import json
import os
import queue
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

REPO_ROOT = Path(__file__).resolve().parents[3]

_STRIP_EXACT_ENV = frozenset(
    {
        "RUST_LOG",  # Exercise application defaults unless a test opts into a filter.
        "CFM_DATA_DIR",
        "CFM_GEOIP_ENDPOINTS",
        "CFM_GITHUB_API_BASE",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    }
)
_STRIP_PREFIX_ENV = ("CFM_", "CAMOU_CONFIG", "CAMOU_PREFS")


def resolve_cfm_cli_bin(override: str | Path | None = None) -> Path:
    """Resolve `cfm-cli` executable path and fail loudly if missing.

    Priority:
      1. Explicit `override` / `--cfm-cli`
      2. `CFM_CLI_BIN` environment variable
      3. `<repo_root>/target/debug/cfm-cli` (or `cfm-cli.exe` on Windows)
    """
    if override is not None and str(override).strip():
        p = Path(override)
    elif os.environ.get("CFM_CLI_BIN"):
        p = Path(os.environ["CFM_CLI_BIN"])
    else:
        exe_name = "cfm-cli.exe" if os.name == "nt" else "cfm-cli"
        p = REPO_ROOT / "target" / "debug" / exe_name

    if not (p.is_file() and os.access(p, os.X_OK)):
        raise AssertionError(
            f"cfm-cli binary not found or not executable at {p}. "
            "Build it with `cargo build --bin cfm-cli` or pass --cfm-cli / CFM_CLI_BIN."
        )
    return p.resolve()


def build_clean_env(
    *,
    base_env: dict[str, str] | None = None,
    extra_env: dict[str, str] | None = None,
    xdg_data_home: Path | None = None,
    preserve_camou_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Create a hygienic subprocess environment free from host proxy/keyring/Camoufox pollution."""
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        if k in _STRIP_EXACT_ENV:
            continue
        if k.startswith(_STRIP_PREFIX_ENV):
            continue
        env[k] = v

    # Never touch host desktop Secret Service / gnome-keyring.
    env["DBUS_SESSION_BUS_ADDRESS"] = ""
    if xdg_data_home is not None:
        env["XDG_DATA_HOME"] = str(xdg_data_home)

    if base_env:
        for k, v in base_env.items():
            if v is None:  # type: ignore[comparison-overlap]
                env.pop(k, None)
            else:
                env[k] = str(v)

    if extra_env:
        for k, v in extra_env.items():
            if v is None:  # type: ignore[comparison-overlap]
                env.pop(k, None)
            else:
                env[k] = str(v)

    if preserve_camou_env:
        for k, v in preserve_camou_env.items():
            env[k] = str(v)

    return env


@dataclass
class CfmError(Exception):
    """Structured F004 `AppError { code, params }` returned by `cfm-cli`."""

    code: str
    params: dict[str, str]
    cmd: str
    raw_response: dict[str, Any]
    stderr: str = ""

    def __str__(self) -> str:
        return f"CfmError(cmd={self.cmd!r}, code={self.code!r}, params={self.params!r})"


@dataclass(frozen=True)
class CfmResponse:
    ok: bool
    data: Any
    error: CfmError | None
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: float


def _validate_envelope(
    obj: Any,
    *,
    cmd: str,
    raw_stdout: str,
    stderr: str,
    exit_code: int | None,
    expected_id: int | None = None,
) -> tuple[bool, Any, CfmError | None]:
    if not isinstance(obj, dict):
        raise AssertionError(
            f"cfm-cli {cmd!r} returned non-object JSON: {obj!r}\nstdout={raw_stdout!r}\nstderr={stderr!r}"
        )
    if expected_id is not None:
        resp_id = obj.get("id")
        if isinstance(resp_id, bool) or resp_id != expected_id:
            raise AssertionError(
                f"cfm-cli session id mismatch for {cmd!r}: expected {expected_id}, got {resp_id!r}\n"
                f"response={obj!r}\nstderr={stderr!r}"
            )
    if "ok" not in obj or not isinstance(obj["ok"], bool):
        raise AssertionError(
            f"cfm-cli {cmd!r} envelope missing boolean 'ok': {obj!r}\nstderr={stderr!r}"
        )

    if obj["ok"] is True:
        if exit_code is not None and exit_code != 0:
            raise AssertionError(
                f"cfm-cli {cmd!r} returned ok=true with non-zero exit_code={exit_code}\n"
                f"stdout={raw_stdout!r}\nstderr={stderr!r}"
            )
        if "data" not in obj:
            raise AssertionError(f"cfm-cli {cmd!r} ok=true envelope missing 'data': {obj!r}")
        return True, obj["data"], None

    # ok == False -> enforce strict F004 structured AppError contract
    if exit_code is not None and exit_code != 1:
        raise AssertionError(
            f"cfm-cli {cmd!r} returned ok=false with exit_code={exit_code} (expected 1)\n"
            f"stdout={raw_stdout!r}\nstderr={stderr!r}"
        )
    err = obj.get("error")
    if not isinstance(err, dict):
        raise AssertionError(f"cfm-cli {cmd!r} ok=false envelope missing dict 'error': {obj!r}")
    err_keys = set(err.keys())
    if err_keys != {"code", "params"}:
        raise AssertionError(
            f"F004 violation on {cmd!r}: error keys must be strictly {{'code', 'params'}}, got {err_keys!r} "
            f"(no raw backend prose fields allowed). Full error: {err!r}"
        )
    code = err["code"]
    params = err["params"]
    if not isinstance(code, str) or not code.strip():
        raise AssertionError(f"F004 violation on {cmd!r}: error.code must be non-empty str, got {code!r}")
    if not isinstance(params, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in params.items()):
        raise AssertionError(
            f"F004 violation on {cmd!r}: error.params must be dict[str, str], got {params!r}"
        )
    return False, None, CfmError(code=code, params=params, cmd=cmd, raw_response=obj, stderr=stderr)


class CfmCliClient:
    """One-shot `cfm-cli exec` driver and factory for persistent `CfmCliSession`."""

    def __init__(
        self,
        bin_path: Path,
        *,
        data_dir: Path | None = None,
        exe_dir: Path | None = None,
        xdg_data_home: Path | None = None,
        base_env: dict[str, str] | None = None,
        default_timeout: float = 30.0,
    ) -> None:
        self.bin_path = Path(bin_path)
        self.data_dir = Path(data_dir) if data_dir is not None else None
        self.exe_dir = Path(exe_dir) if exe_dir is not None else None
        self.xdg_data_home = Path(xdg_data_home) if xdg_data_home is not None else None
        self.base_env = dict(base_env or {})
        self.default_timeout = float(default_timeout)

    def _global_argv(
        self,
        *,
        data_dir: Path | None = None,
        exe_dir: Path | None = None,
        omit_data_dir_flag: bool = False,
    ) -> list[str]:
        argv = [str(self.bin_path)]
        eff_data_dir = None if omit_data_dir_flag else (data_dir if data_dir is not None else self.data_dir)
        eff_exe_dir = exe_dir if exe_dir is not None else self.exe_dir
        if eff_data_dir is not None:
            argv.extend(["--data-dir", str(eff_data_dir)])
        if eff_exe_dir is not None:
            argv.extend(["--exe-dir", str(eff_exe_dir)])
        return argv

    def exec_raw(
        self,
        cmd: str,
        args: dict[str, Any] | None = None,
        *,
        data_dir: Path | None = None,
        exe_dir: Path | None = None,
        env: dict[str, str] | None = None,
        preserve_camou_env: dict[str, str] | None = None,
        timeout: float | None = None,
        omit_data_dir_flag: bool = False,
    ) -> CfmResponse:
        argv = self._global_argv(data_dir=data_dir, exe_dir=exe_dir, omit_data_dir_flag=omit_data_dir_flag)
        argv.extend(["exec", cmd])
        if args is not None:
            argv.extend(["--input", json.dumps(args, ensure_ascii=False)])

        sub_env = build_clean_env(
            base_env=self.base_env,
            extra_env=env,
            xdg_data_home=self.xdg_data_home,
            preserve_camou_env=preserve_camou_env,
        )
        t0 = time.monotonic()
        proc = subprocess.run(
            argv,
            env=sub_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout or self.default_timeout,
            check=False,
        )
        duration_ms = (time.monotonic() - t0) * 1000.0
        raw_stdout = proc.stdout
        lines = [ln for ln in raw_stdout.splitlines() if ln.strip()]
        if len(lines) != 1:
            raise AssertionError(
                f"cfm-cli exec {cmd!r} must print exactly 1 JSON line to stdout, got {len(lines)} lines.\n"
                f"exit_code={proc.returncode}\nstdout={raw_stdout!r}\nstderr={proc.stderr!r}"
            )
        try:
            obj = json.loads(lines[0])
        except json.JSONDecodeError as exc:
            raise AssertionError(
                f"cfm-cli exec {cmd!r} printed invalid JSON: {exc}\n"
                f"exit_code={proc.returncode}\nstdout={raw_stdout!r}\nstderr={proc.stderr!r}"
            ) from exc

        ok, data, error = _validate_envelope(
            obj,
            cmd=cmd,
            raw_stdout=raw_stdout,
            stderr=proc.stderr,
            exit_code=proc.returncode,
        )
        return CfmResponse(
            ok=ok,
            data=data,
            error=error,
            exit_code=proc.returncode,
            stdout=raw_stdout,
            stderr=proc.stderr,
            duration_ms=duration_ms,
        )

    def exec(self, cmd: str, args: dict[str, Any] | None = None, **kw: Any) -> Any:
        resp = self.exec_raw(cmd, args, **kw)
        if not resp.ok:
            assert resp.error is not None
            raise resp.error
        return resp.data

    def exec_expect_error(
        self,
        cmd: str,
        expected_code: str,
        args: dict[str, Any] | None = None,
        *,
        expected_param_keys: Iterable[str] = (),
        **kw: Any,
    ) -> CfmError:
        resp = self.exec_raw(cmd, args, **kw)
        if resp.ok:
            raise AssertionError(
                f"Expected error {expected_code!r} from cfm-cli exec {cmd!r}, but succeeded with data={resp.data!r}"
            )
        assert resp.error is not None
        if resp.error.code != expected_code:
            raise AssertionError(
                f"Expected ErrorCode {expected_code!r} from {cmd!r}, got {resp.error.code!r} "
                f"(params={resp.error.params!r}, stderr={resp.stderr!r})"
            )
        for key in expected_param_keys:
            if key not in resp.error.params:
                raise AssertionError(
                    f"Expected param key {key!r} in error {expected_code!r} from {cmd!r}, "
                    f"got params={resp.error.params!r}"
                )
        return resp.error

    def session(
        self,
        *,
        data_dir: Path | None = None,
        exe_dir: Path | None = None,
        env: dict[str, str] | None = None,
        preserve_camou_env: dict[str, str] | None = None,
        timeout: float | None = None,
        auto_shutdown_profiles: bool = True,
        omit_data_dir_flag: bool = False,
    ) -> "CfmCliSession":
        argv = self._global_argv(data_dir=data_dir, exe_dir=exe_dir, omit_data_dir_flag=omit_data_dir_flag)
        argv.append("session")
        sub_env = build_clean_env(
            base_env=self.base_env,
            extra_env=env,
            xdg_data_home=self.xdg_data_home,
            preserve_camou_env=preserve_camou_env,
        )
        return CfmCliSession(
            argv=argv,
            env=sub_env,
            default_timeout=timeout or self.default_timeout,
            auto_shutdown_profiles=auto_shutdown_profiles,
        )


_EOF_SENTINEL = object()


class CfmCliSession:
    """Persistent JSON-Lines `cfm-cli session` driver with threaded I/O and zero-zombie cleanup."""

    def __init__(
        self,
        *,
        argv: list[str],
        env: dict[str, str],
        default_timeout: float = 30.0,
        auto_shutdown_profiles: bool = True,
    ) -> None:
        self.argv = list(argv)
        self.env = dict(env)
        self.default_timeout = float(default_timeout)
        self.auto_shutdown_profiles = auto_shutdown_profiles
        self._proc: subprocess.Popen[str] | None = None
        self._next_id = 0
        self._write_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[int, queue.Queue[Any]] = {}
        self._eof_reached = False
        self._stderr_lines: collections.deque[str] = collections.deque(maxlen=500)
        self._stderr_lock = threading.Lock()
        self._stdout_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._closed = False
        self.event_history: list[dict[str, Any]] = []

    def start(self) -> "CfmCliSession":
        if self._proc is not None:
            return self
        self._proc = subprocess.Popen(
            self.argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.env,
            text=True,
            encoding="utf-8",
            bufsize=1,
            start_new_session=True,
        )
        assert self._proc.stdout is not None and self._proc.stderr is not None

        def _read_stdout(stream: Any) -> None:
            try:
                for line in stream:
                    target_q: queue.Queue[Any] | None = None
                    try:
                        parsed = json.loads(line)
                        rid = parsed.get("id") if isinstance(parsed, dict) else None
                    except Exception:
                        rid = None
                    with self._pending_lock:
                        if isinstance(rid, int) and not isinstance(rid, bool) and rid in self._pending:
                            target_q = self._pending[rid]
                        elif len(self._pending) == 1:
                            target_q = next(iter(self._pending.values()))
                    if target_q is not None:
                        target_q.put(line)
            except Exception:
                pass
            finally:
                with self._pending_lock:
                    self._eof_reached = True
                    for q in list(self._pending.values()):
                        q.put(_EOF_SENTINEL)

        def _read_stderr(stream: Any) -> None:
            try:
                for line in stream:
                    with self._stderr_lock:
                        self._stderr_lines.append(line.rstrip("\n"))
            except Exception:
                pass

        self._stdout_thread = threading.Thread(
            target=_read_stdout, args=(self._proc.stdout,), name=f"cfm-stdout-{self._proc.pid}", daemon=True
        )
        self._stderr_thread = threading.Thread(
            target=_read_stderr, args=(self._proc.stderr,), name=f"cfm-stderr-{self._proc.pid}", daemon=True
        )
        self._stdout_thread.start()
        self._stderr_thread.start()
        return self

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self._proc is not None else None

    @property
    def recent_stderr(self) -> str:
        with self._stderr_lock:
            return "\n".join(self._stderr_lines)

    def send_request(self, cmd: str, args: dict[str, Any] | None = None) -> tuple[int, float]:
        """Write a JSON-Lines request asynchronously and return `(req_id, start_monotonic)`."""
        if self._proc is None:
            self.start()
        assert self._proc is not None and self._proc.stdin is not None

        with self._write_lock:
            self._next_id += 1
            req_id = self._next_id
            resp_q: queue.Queue[Any] = queue.Queue()
            with self._pending_lock:
                if self._eof_reached:
                    resp_q.put(_EOF_SENTINEL)
                self._pending[req_id] = resp_q

            payload = {"id": req_id, "cmd": cmd, "args": args if args is not None else {}}
            line_out = json.dumps(payload, ensure_ascii=False) + "\n"
            t0 = time.monotonic()
            try:
                self._proc.stdin.write(line_out)
                self._proc.stdin.flush()
            except (BrokenPipeError, OSError) as exc:
                with self._pending_lock:
                    self._pending.pop(req_id, None)
                raise AssertionError(
                    f"Failed writing {cmd!r} to cfm-cli session (rc={self._proc.poll()}): {exc}\n"
                    f"stderr={self.recent_stderr}"
                ) from exc
            return req_id, t0

    def wait_response(
        self,
        req_id: int,
        cmd: str,
        *,
        started_at: float | None = None,
        timeout: float | None = None,
    ) -> CfmResponse:
        """Await response matching `req_id` and strictly validate the JSON envelope."""
        assert self._proc is not None
        with self._pending_lock:
            resp_q = self._pending.get(req_id)
        if resp_q is None:
            raise AssertionError(f"No pending request with id={req_id} for {cmd!r}")

        wait_s = timeout or self.default_timeout
        t0 = started_at if started_at is not None else time.monotonic()
        try:
            item = resp_q.get(timeout=wait_s)
        except queue.Empty as exc:
            with self._pending_lock:
                self._pending.pop(req_id, None)
            raise TimeoutError(
                f"Timed out after {wait_s}s waiting for cfm-cli session response to {cmd!r} (id={req_id}).\n"
                f"stderr={self.recent_stderr}"
            ) from exc
        finally:
            with self._pending_lock:
                self._pending.pop(req_id, None)

        duration_ms = (time.monotonic() - t0) * 1000.0
        if item is _EOF_SENTINEL:
            rc = self._proc.poll()
            raise AssertionError(
                f"cfm-cli session exited prematurely (rc={rc}) before answering {cmd!r} (id={req_id}).\n"
                f"stderr={self.recent_stderr}"
            )

        raw_line = str(item)
        try:
            obj = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            raise AssertionError(
                f"cfm-cli session returned invalid JSON for {cmd!r}: {exc}\n"
                f"raw_line={raw_line!r}\nstderr={self.recent_stderr}"
            ) from exc

        ok, data, error = _validate_envelope(
            obj,
            cmd=cmd,
            raw_stdout=raw_line,
            stderr=self.recent_stderr,
            exit_code=None,
            expected_id=req_id,
        )
        return CfmResponse(
            ok=ok,
            data=data,
            error=error,
            exit_code=None,
            stdout=raw_line,
            stderr=self.recent_stderr,
            duration_ms=duration_ms,
        )

    def call_raw(
        self,
        cmd: str,
        args: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> CfmResponse:
        req_id, t0 = self.send_request(cmd, args)
        return self.wait_response(req_id, cmd, started_at=t0, timeout=timeout)

    def call(self, cmd: str, args: dict[str, Any] | None = None, *, timeout: float | None = None) -> Any:
        resp = self.call_raw(cmd, args, timeout=timeout)
        if not resp.ok:
            assert resp.error is not None
            raise resp.error
        return resp.data

    def call_expect_error(
        self,
        cmd: str,
        expected_code: str,
        args: dict[str, Any] | None = None,
        *,
        expected_param_keys: Iterable[str] = (),
        timeout: float | None = None,
    ) -> CfmError:
        resp = self.call_raw(cmd, args, timeout=timeout)
        if resp.ok:
            raise AssertionError(
                f"Expected error {expected_code!r} from session {cmd!r}, but succeeded with data={resp.data!r}"
            )
        assert resp.error is not None
        if resp.error.code != expected_code:
            raise AssertionError(
                f"Expected ErrorCode {expected_code!r} from session {cmd!r}, got {resp.error.code!r} "
                f"(params={resp.error.params!r}, stderr={resp.stderr!r})"
            )
        for key in expected_param_keys:
            if key not in resp.error.params:
                raise AssertionError(
                    f"Expected param key {key!r} in error {expected_code!r} from session {cmd!r}, "
                    f"got params={resp.error.params!r}"
                )
        return resp.error

    def poll_events(self, *, timeout: float = 10.0) -> list[dict[str, Any]]:
        data = self.call("poll_events", {}, timeout=timeout)
        events = data if isinstance(data, list) else data.get("events", [])
        if events:
            self.event_history.extend(events)
        return list(events)

    def wait_for_event(
        self,
        event_name: str,
        predicate: Callable[[dict[str, Any]], bool] | None = None,
        *,
        timeout: float = 10.0,
        poll_interval: float = 0.05,
        search_history: bool = True,
    ) -> dict[str, Any]:
        def _matches(ev: dict[str, Any]) -> bool:
            name = ev.get("event") or ev.get("name")
            if name != event_name:
                return False
            if predicate is None:
                return True
            payload = ev.get("payload", ev)
            return bool(predicate(payload))

        if search_history:
            for ev in self.event_history:
                if _matches(ev):
                    return ev

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            batch = self.poll_events(timeout=min(5.0, max(1.0, deadline - time.monotonic())))
            for ev in batch:
                if _matches(ev):
                    return ev
            time.sleep(poll_interval)

        raise TimeoutError(
            f"Timed out after {timeout}s waiting for event {event_name!r}.\n"
            f"Observed events: {self.event_history!r}\n"
            f"stderr: {self.recent_stderr}"
        )

    def kill_hard(self, *, include_process_group: bool = False) -> None:
        """Send immediate SIGKILL skipping graceful shutdown (for zombie-lease crash tests)."""
        self._closed = True
        proc = self._proc
        if proc is None:
            return
        try:
            if include_process_group:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                pass
        finally:
            self._close_streams()

    def close(self) -> int | None:
        if self._closed:
            return self._proc.returncode if self._proc is not None else None
        self._closed = True
        proc = self._proc
        if proc is None:
            return None

        if proc.poll() is None and self.auto_shutdown_profiles:
            try:
                self.call_raw("shutdown_all_running_profiles", {}, timeout=5.0)
            except Exception:
                pass

        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError:
                pass

        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass

        self._close_streams()
        return proc.returncode

    def _close_streams(self) -> None:
        proc = self._proc
        if proc is not None:
            for s in (proc.stdin, proc.stdout, proc.stderr):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
        for t in (self._stdout_thread, self._stderr_thread):
            if t is not None and t.is_alive():
                t.join(timeout=2.0)

    def __enter__(self) -> "CfmCliSession":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
