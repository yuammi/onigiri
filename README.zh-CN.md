# Onigiri

**n browsers. One Onigiri.** · [English](README.md)

在本机分开管理工作、测试和个人浏览环境。每份配置都有独立的浏览器数据，可单独选择内核版本、扩展和代理。无需注册，不收集使用情况遥测数据。

[下载 Windows x64 版](https://github.com/yuammi/onigiri/releases) · [从源码构建](docs/BUILD.md) · [问题与建议](https://github.com/yuammi/onigiri/issues)

![Onigiri 浅色模式下的配置卡片](docs/images/light.png)

[深色预览](docs/images/dark.png)

<details>
<summary>查看分组与新建配置演示</summary>

![管理分组和新建配置](docs/images/tour.gif)

</details>

## 快速开始

| Windows x64 | 使用方式 |
| --- | --- |
| 安装版 · `setup.exe` | 为当前 Windows 用户安装，数据保存在用户目录。 |
| 便携版 · `portable.zip` | 程序和数据放在同一个可写目录，解压即可使用。 |

1. 运行安装包，或完整解压便携版 ZIP。程序尚未签名，SmartScreen 可能会提示风险。
2. 打开「设置 → 浏览器内核」，下载或导入 Camoucat 或 Chromium。内核需单独获取，分别遵循上游许可。
3. 新建配置，选择内核，点击「启动」。

升级前请退出 Onigiri，备份[完整数据目录](PRIVACY.md)。发现安全漏洞时，请[私密报告](SECURITY.md)。

## 许可

[Onigiri 社区许可 1.0](LICENSE) 允许个人和企业内部免费使用。转售、收费托管等用途须[事先取得书面授权](COMMERCIAL.md)。[第三方声明](THIRD_PARTY_NOTICES.txt)
