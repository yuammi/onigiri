# Desktop architecture · 桌面端架构

## Application · 应用结构

The [React interface](../apps/desktop/src) calls typed Tauri commands. The [Rust application](../crates) manages profiles, browser processes, proxies, storage and the vault. The CLI uses the same application layer. A browser preview tests the interface separately from native WebView2 and Windows integration.

[React 界面](../apps/desktop/src) 通过带类型的 Tauri 命令调用 [Rust 应用层](../crates)。应用层管理配置、浏览器进程、代理、存储和保险库。命令行工具复用这一层。浏览器预览用于测试界面，原生 WebView2 和 Windows 集成需要单独验证。

## Compatibility · 兼容性

The application identifier, database migrations, vault binding, archive formats and portable marker determine how existing installations find and recover data. Camoucat retains the `camoufox` identifier in saved settings and paths. The downloader recognizes both generations of asset names.

应用标识、数据库迁移、保险库绑定、归档格式和便携模式标记影响已有数据的定位与恢复。Camoucat 在保存的设置和路径中沿用 `camoufox` 标识，下载器兼容新旧两种资源命名。

Browser engines, optional extensions and GeoIP databases are obtained separately. See [data and privacy](../PRIVACY.md) for local storage and access through the optional API and MCP.

浏览器内核、可选扩展和 GeoIP 数据库均需单独获取。有关本地存储及可选 API 和 MCP 的权限，请参阅[数据与隐私](../PRIVACY.md)。
