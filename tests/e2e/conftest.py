"""Pytest configuration, CLI overrides, Playwright sys.path bridge, and isolated fixtures.

Guarantees:
  - Never touches host ~/.local/share/Onigiri or host D-Bus keyring.
  - Never resolves or executes `cfm-cli` or Vite during `--collect-only`.
  - Guarantees full socket/thread/process-group cleanup in `finally` blocks.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Callable, Iterator

E2E_ROOT = Path(__file__).resolve().parent
if str(E2E_ROOT) not in sys.path:
    sys.path.insert(0, str(E2E_ROOT))

from harness._bootstrap import ensure_playwright_importable  # noqa: E402

try:
    ensure_playwright_importable()
except ImportError:
    pass

import pytest  # noqa: E402

from harness.cli_client import CfmCliClient, CfmCliSession, REPO_ROOT, resolve_cfm_cli_bin  # noqa: E402
from harness.ui_driver import UiSession, ViteServer, resolve_desktop_dir  # noqa: E402
from mocks.echo_server import HttpEchoServer, TcpEchoServer  # noqa: E402
from mocks.fake_camoufox import build_fake_kernel_zip  # noqa: E402
from mocks.geoip_server import MockGeoIpServer  # noqa: E402
from mocks.github_releases import MockGitHubReleasesServer  # noqa: E402
from mocks.http_proxy import MockHttpProxy  # noqa: E402
from mocks.socks5_proxy import MockSocks5Proxy  # noqa: E402


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("camoufox-e2e")
    group.addoption(
        "--cfm-cli",
        action="store",
        default=None,
        help="Path to compiled `cfm-cli` binary (default: target/debug/cfm-cli or $CFM_CLI_BIN).",
    )
    group.addoption(
        "--desktop-dir",
        "--ui-dir",
        dest="desktop_dir",
        action="store",
        default=None,
        help="Path to `apps/desktop` directory for Playwright UI tests.",
    )
    group.addoption(
        "--ui-mode",
        action="store",
        choices=["preview", "dev"],
        default=None,
        help="Vite server mode for UI tests (preview or dev).",
    )
    group.addoption(
        "--headed",
        action="store_true",
        default=False,
        help="Launch Playwright Chromium headed (headless=False on DISPLAY=:99).",
    )


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture
def isolated_data_root(tmp_path: Path) -> Path:
    d = tmp_path / "data_root"
    d.mkdir(parents=True, exist_ok=True)
    return d


@pytest.fixture
def isolated_xdg_home(tmp_path: Path) -> Path:
    d = tmp_path / "xdg_data_home"
    d.mkdir(parents=True, exist_ok=True)
    return d


@pytest.fixture
def portable_exe_dir(tmp_path: Path) -> Path:
    exe_dir = tmp_path / "portable_app"
    exe_dir.mkdir(parents=True, exist_ok=True)
    (exe_dir / "portable.flag").write_text("", encoding="utf-8")
    return exe_dir


@pytest.fixture
def cfm_cli_bin(request: pytest.FixtureRequest) -> Path:
    override = request.config.getoption("--cfm-cli")
    return resolve_cfm_cli_bin(override)


@pytest.fixture
def cfm_cli(cfm_cli_bin: Path, isolated_data_root: Path, isolated_xdg_home: Path) -> CfmCliClient:
    return CfmCliClient(
        cfm_cli_bin,
        data_dir=isolated_data_root,
        xdg_data_home=isolated_xdg_home,
    )


@pytest.fixture
def cfm_session(cfm_cli: CfmCliClient) -> Iterator[CfmCliSession]:
    sess = cfm_cli.session()
    sess.start()
    try:
        yield sess
    finally:
        sess.close()


@pytest.fixture
def mock_echo() -> Iterator[HttpEchoServer]:
    srv = HttpEchoServer()
    srv.start()
    try:
        yield srv
    finally:
        srv.stop()


@pytest.fixture
def mock_tcp_echo() -> Iterator[TcpEchoServer]:
    srv = TcpEchoServer()
    srv.start()
    try:
        yield srv
    finally:
        srv.stop()


@pytest.fixture
def mock_http_proxy() -> Iterator[MockHttpProxy]:
    srv = MockHttpProxy(username="proxyuser", password="proxypass")
    srv.start()
    try:
        yield srv
    finally:
        srv.stop()


@pytest.fixture
def mock_socks5_proxy() -> Iterator[MockSocks5Proxy]:
    srv = MockSocks5Proxy(username="socksuser", password="sockspass")
    srv.start()
    try:
        yield srv
    finally:
        srv.stop()


@pytest.fixture
def mock_geoip() -> Iterator[MockGeoIpServer]:
    srv = MockGeoIpServer()
    srv.start()
    try:
        yield srv
    finally:
        srv.stop()


@pytest.fixture
def mock_github(tmp_path: Path) -> Iterator[MockGitHubReleasesServer]:
    srv = MockGitHubReleasesServer(work_dir=tmp_path / "mock_gh_assets", padding_bytes=131072)
    srv.start()
    try:
        yield srv
    finally:
        srv.stop()


@pytest.fixture
def fake_camoufox_zip(tmp_path: Path) -> tuple[Path, str]:
    return build_fake_kernel_zip(
        tmp_path / "camoufox-159.0-beta.43-lin.x86_64.zip",
        version="159.0-beta.43",
        platform="lin.x86_64",
        padding_bytes=16384,
    )


@pytest.fixture
def vite_server_factory(request: pytest.FixtureRequest) -> Iterator[Callable[[], ViteServer]]:
    desktop_override = request.config.getoption("desktop_dir")
    ui_mode = request.config.getoption("--ui-mode")
    created: list[ViteServer] = []

    def _create() -> ViteServer:
        desktop_dir = resolve_desktop_dir(desktop_override)
        srv = ViteServer(desktop_dir=desktop_dir, mode=ui_mode)
        created.append(srv)
        return srv

    try:
        yield _create
    finally:
        for srv in reversed(created):
            srv.stop()


@pytest.fixture
def ui_session_factory(request: pytest.FixtureRequest) -> Iterator[Callable[..., UiSession]]:
    headed = bool(request.config.getoption("--headed"))
    created: list[UiSession] = []

    def _create(
        *,
        locale: str = "en-US",
        cfm_session: CfmCliSession | None = None,
        block_external_network: bool = True,
    ) -> UiSession:
        for prev in created:
            prev.close()
        created.clear()
        ui = UiSession(headed=headed, locale=locale, block_external_network=block_external_network)
        created.append(ui)
        ui.start()
        if cfm_session is not None:
            ui.attach_cfm_session(cfm_session)
        return ui

    try:
        yield _create
    finally:
        for ui in reversed(created):
            ui.close()
