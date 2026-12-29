"""Pure-stdlib bidirectional sys.path bridge between pyenv python3 (playwright)
and pipx pytest (pytest 9.2.0).

Allows BOTH:
  - `python3 tests/e2e/run_e2e.py ...`
  - `pytest -c tests/e2e/pytest.ini ...`
to import both `pytest` and `playwright.sync_api` seamlessly with zero pip installs.
"""

from __future__ import annotations

import glob
import importlib
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

E2E_ROOT = Path(__file__).resolve().parent.parent


def ensure_e2e_on_syspath() -> Path:
    """Ensure `tests/e2e` is on `sys.path` so `harness`, `mocks`, `fixtures` import cleanly."""
    root_str = str(E2E_ROOT)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)
    return E2E_ROOT


def _append_unique(path_str: str) -> bool:
    p = Path(path_str)
    if p.is_dir():
        resolved = str(p.resolve())
        if resolved not in sys.path and path_str not in sys.path:
            sys.path.append(resolved)
        return True
    return False


def _discover_site_packages_from_script_shebang(script_path: Path) -> list[str]:
    candidates: list[str] = []
    try:
        with script_path.open("rb") as fh:
            first_line = fh.readline(512).decode("utf-8", errors="ignore").strip()
    except OSError:
        return candidates
    if not first_line.startswith("#!"):
        return candidates
    interp = first_line[2:].strip().split()[0]
    interp_path = Path(interp)
    if interp_path.name == "env":
        parts = first_line[2:].strip().split()
        if len(parts) >= 2:
            resolved = shutil.which(parts[1])
            if resolved:
                interp_path = Path(resolved)
    venv_root = interp_path.parent.parent
    for pattern in (
        str(venv_root / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages"),
        str(venv_root / "lib" / "python3.*" / "site-packages"),
    ):
        for match in sorted(glob.glob(pattern)):
            if match not in candidates:
                candidates.append(match)
    return candidates


def ensure_pytest_importable() -> Any:
    """Ensure `pytest` can be imported inside pyenv python3 (or any interpreter)."""
    ensure_e2e_on_syspath()
    try:
        return importlib.import_module("pytest")
    except ImportError:
        pass

    candidates: list[str] = []
    pytest_bin = shutil.which("pytest")
    if pytest_bin:
        candidates.extend(_discover_site_packages_from_script_shebang(Path(pytest_bin)))

    for fixed_bin in ("/opt/pipx/bin/pytest", "/usr/local/bin/pytest"):
        p = Path(fixed_bin)
        if p.is_file():
            candidates.extend(_discover_site_packages_from_script_shebang(p))

    for pattern in (
        f"/opt/pipx/venvs/pytest/lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages",
        "/opt/pipx/venvs/pytest/lib/python3.*/site-packages",
    ):
        candidates.extend(sorted(glob.glob(pattern)))

    for cand in candidates:
        if _append_unique(cand):
            try:
                return importlib.import_module("pytest")
            except ImportError:
                continue

    raise ImportError(
        "Unable to locate pytest site-packages. Tried: "
        + (", ".join(candidates) if candidates else "<none>")
    )


def ensure_playwright_importable() -> Any:
    """Ensure `playwright` can be imported even when running under `/opt/pipx/bin/pytest`."""
    ensure_e2e_on_syspath()
    try:
        return importlib.import_module("playwright")
    except ImportError:
        pass

    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}"
    candidates: list[str] = []

    # 1. Fast filesystem discovery for pyenv / standard Python installs matching ABI.
    for pattern in (
        f"/opt/pyenv/versions/{py_ver}.*/lib/python{py_ver}/site-packages",
        f"/opt/pyenv/versions/*/lib/python{py_ver}/site-packages",
        f"/usr/local/lib/python{py_ver}/dist-packages",
        f"/usr/local/lib/python{py_ver}/site-packages",
        f"/usr/lib/python{py_ver}/dist-packages",
        os.path.expanduser(f"~/.local/lib/python{py_ver}/site-packages"),
    ):
        for match in sorted(glob.glob(pattern), reverse=True):
            if match not in candidates:
                candidates.append(match)

    for cand in candidates:
        if (Path(cand) / "playwright").is_dir():
            _append_unique(cand)
            try:
                return importlib.import_module("playwright")
            except ImportError:
                continue

    # 2. Subprocess probe against default `python3` if filesystem patterns missed it.
    py3 = shutil.which("python3")
    if py3 and Path(py3).resolve() != Path(sys.executable).resolve():
        try:
            proc = subprocess.run(
                [
                    py3,
                    "-c",
                    "import playwright, pathlib; print(pathlib.Path(playwright.__file__).resolve().parent.parent)",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                sp = proc.stdout.strip()
                if sp and _append_unique(sp):
                    return importlib.import_module("playwright")
        except (OSError, subprocess.SubprocessError):
            pass

    raise ImportError(
        "Unable to locate playwright site-packages from pipx/pytest environment. "
        f"Searched candidates: {candidates}"
    )
