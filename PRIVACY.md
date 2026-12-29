# Data and privacy · 数据与隐私

## Local storage and recovery

Onigiri stores your profiles, proxy settings, vault, logs and backups on your computer. No account is required and Onigiri collects no usage analytics.

- Windows installer — `%LOCALAPPDATA%\Onigiri`
- Portable ZIP — the `data` folder next to `portable.flag`

Keep data out of shared folders. Set a master password before storing sensitive data. The vault does not protect all browser files, exports, logs or clipboard contents. Before upgrading, close Onigiri and its browsers and back up the entire data folder. A database snapshot omits browser files. Recovery on another computer may require the original system credentials, local keys or master password.

Deleted profiles may remain in the recycle bin, backups and exports. Before permanent removal, close related processes and check those copies and any separate credentials.

## Network and access

Version checks and engine downloads contact GitHub, upstream servers or your chosen mirror. Online proxy checks and location lookups expose the exit IP to services such as ipwho.is, ipinfo.io and ipapi.co. You can supply your own offline GeoIP database. Browsers, websites, extensions and update services have their own privacy policies.

Local API, MCP and debugging clients can control profiles and access data. Grant access only to trusted clients, protect keys and revoke unused permissions. Remove sensitive data before sharing diagnostics.

## 本地存储与恢复

Onigiri 将配置、代理设置、保险库、日志和备份保存在本机。无需注册，不收集使用情况分析数据。

- Windows 安装版默认使用 `%LOCALAPPDATA%\Onigiri`。
- 便携版使用 `portable.flag` 旁的 `data` 目录。

请避免使用共享文件夹，存放敏感数据前设置主密码。保险库无法保护所有浏览器文件、导出文件、日志和剪贴板内容。升级前请关闭 Onigiri 及其启动的浏览器，备份整个数据目录。数据库快照不含浏览器文件，换机恢复时可能还需要原系统凭据、本机密钥或主密码。

删除的配置可能仍在回收站、备份和导出文件中。彻底删除前，请先关闭相关进程，检查这些副本和单独保存的凭据。

## 网络与访问权限

版本检查和内核下载会访问 GitHub、上游服务器或指定镜像。在线代理检测和定位查询会向所用服务披露出口 IP，服务包括 ipwho.is、ipinfo.io 和 ipapi.co 等。你也可以自行提供离线 GeoIP 数据库。浏览器、网站、扩展及更新服务分别遵循各自的隐私政策。

本地 API、MCP 和调试客户端可以操作配置并访问数据。请仅授权可信客户端，妥善保管密钥，撤销不再使用的权限。分享诊断信息前请移除敏感数据。
