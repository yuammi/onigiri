#!/usr/bin/env python3
"""Unified CLI runner for the Onigiri opaque-box E2E test suite.

Supports:
  python3 tests/e2e/run_e2e.py --selftest
  python3 tests/e2e/run_e2e.py --tier 1
  python3 tests/e2e/run_e2e.py --tier 1,2 --collect-only -q
  python3 tests/e2e/run_e2e.py --all
  python3 tests/e2e/run_e2e.py --tier 4 --ui-mode preview --headed
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

E2E_DIR = Path(__file__).resolve().parent
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

from harness._bootstrap import ensure_playwright_importable, ensure_pytest_importable  # noqa: E402


def _parse_tiers(raw_tiers: list[str]) -> list[str]:
    selected: list[str] = []
    for item in raw_tiers:
        for part in item.split(","):
            t = part.strip()
            if not t:
                continue
            if t not in {"1", "2", "3", "4"}:
                raise SystemExit(f"Invalid --tier value '{t}'. Expected one of: 1, 2, 3, 4.")
            if t not in selected:
                selected.append(t)
    return selected


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run_e2e.py",
        description="Run Onigiri opaque-box E2E test tiers or mock self-tests.",
    )
    parser.add_argument(
        "--tier",
        action="append",
        default=[],
        help="Tier(s) to run: 1, 2, 3, or 4 (repeatable or comma-separated, e.g. --tier 1,2).",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run all SUT tiers (1, 2, 3, 4). Default if neither --tier nor --selftest is given.",
    )
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="Run standalone mock/harness/Playwright self-tests (zero SUT dependency).",
    )
    parser.add_argument(
        "--collect-only",
        action="store_true",
        help="Collect tests only without executing SUT binaries.",
    )
    parser.add_argument(
        "--cfm-cli",
        dest="cfm_cli",
        default=None,
        help="Override path to compiled cfm-cli binary.",
    )
    parser.add_argument(
        "--desktop-dir",
        "--ui-dir",
        dest="desktop_dir",
        default=None,
        help="Override path to apps/desktop directory for Playwright UI tests.",
    )
    parser.add_argument(
        "--ui-mode",
        dest="ui_mode",
        choices=["preview", "dev"],
        default=None,
        help="Vite server mode for UI tests (preview or dev).",
    )
    parser.add_argument(
        "--headed",
        action="store_true",
        help="Launch Playwright Chromium headed (headless=False on DISPLAY=:99).",
    )
    parser.add_argument("-k", dest="k_expr", default=None, help="Pytest -k expression.")
    parser.add_argument("-q", "--quiet", action="store_true", help="Quiet pytest output.")
    parser.add_argument("-v", "--verbose", action="count", default=0, help="Verbose pytest output.")
    parser.add_argument("-x", "--exitfirst", action="store_true", help="Stop on first failure.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    ns, passthrough = parser.parse_known_args(argv)

    if ns.selftest and (ns.tier or ns.all):
        parser.error("--selftest cannot be combined with --tier or --all.")

    pytest = ensure_pytest_importable()
    try:
        ensure_playwright_importable()
    except ImportError:
        # Leave explicit ImportError to UI tests if Playwright is genuinely absent.
        pass

    ini_path = E2E_DIR / "pytest.ini"
    pytest_args: list[str] = ["-c", str(ini_path)]

    if ns.cfm_cli:
        os.environ["CFM_CLI_BIN"] = str(Path(ns.cfm_cli).resolve())
        pytest_args.extend(["--cfm-cli", ns.cfm_cli])
    if ns.desktop_dir:
        pytest_args.extend(["--desktop-dir", ns.desktop_dir])
    if ns.ui_mode:
        pytest_args.extend(["--ui-mode", ns.ui_mode])
    if ns.headed:
        pytest_args.append("--headed")

    if ns.collect_only:
        pytest_args.append("--collect-only")
    if ns.k_expr:
        pytest_args.extend(["-k", ns.k_expr])
    if ns.quiet:
        pytest_args.append("-q")
    if ns.verbose:
        pytest_args.append("-" + ("v" * ns.verbose))
    if ns.exitfirst:
        pytest_args.append("-x")

    if ns.selftest:
        pytest_args.extend(
            [
                "-o",
                "python_files=selftest_*.py",
                "-m",
                "selftest",
                str(E2E_DIR / "selftest_mocks.py"),
            ]
        )
    else:
        tiers = _parse_tiers(ns.tier)
        if not tiers or ns.all:
            tiers = ["1", "2", "3", "4"]
        marker_expr = " or ".join(f"tier{t}" for t in tiers)
        pytest_args.extend(["-m", marker_expr])
        for t in tiers:
            pytest_args.append(str(E2E_DIR / f"tier{t}"))

    pytest_args.extend(passthrough)
    rc = pytest.main(pytest_args)
    return int(rc)


if __name__ == "__main__":
    raise SystemExit(main())
