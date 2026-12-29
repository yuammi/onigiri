# Build Onigiri · 从源码构建

[Architecture · 架构](ARCHITECTURE.md) · [Windows downloads · Windows 下载](https://github.com/yuammi/onigiri/releases)

## Requirements · 环境要求

Use stable Rust 1.95 or later, Node.js 22.12 or later and pnpm 12.21.0. Install the [Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/) for your platform. Browser engines are only needed to launch profiles.

请使用 Rust 稳定版 1.95 或更高版本、Node.js 22.12 或更高版本及 pnpm 12.21.0，并安装对应平台的 Tauri 2 依赖。启动浏览器配置时才需要内核。

| Platform · 平台 | Dependencies · 依赖 |
| --- | --- |
| Windows x64 | Visual Studio C++ Build Tools, Windows SDK, WebView2 |
| Linux | WebKitGTK 4.1, GTK 3, [Ubuntu packages · Ubuntu 依赖](../.github/workflows/ci.yml) |

## Run locally · 本地运行

```sh
git clone https://github.com/yuammi/onigiri.git
cd onigiri
pnpm install --frozen-lockfile
pnpm --dir apps/desktop tauri dev
```

## Verify · 验证

Use Bash and Python 3.11 or later. Rust tests use OpenSSL 3 on PATH for temporary local certificates. Run tests with disposable profiles.

请使用 Bash 和 Python 3.11 或更高版本。Rust 测试需要在 PATH 中找到 OpenSSL 3 来生成临时本地证书。请使用临时配置进行测试。

```sh
bash scripts/verify.sh hygiene
bash scripts/verify.sh rust
bash scripts/verify.sh ui
```

For UI preview tests, install pytest, Playwright and Chromium, then run `bash scripts/verify.sh e2e-ui`. For Windows packaging, follow the [Windows build steps](../.github/workflows/ci.yml) to include the MCP executable and license notices.

界面预览测试需安装 pytest、Playwright 和 Chromium，再运行 `bash scripts/verify.sh e2e-ui`。制作 Windows 安装包时，请按 [Windows 构建步骤](../.github/workflows/ci.yml) 一并打包 MCP 可执行文件和许可声明。
