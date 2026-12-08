# ProxyTether

**把手机正在使用的代理网络，共享给热点下的其他设备。**

一个 LSPosed 模块：在系统「设置 → 个人热点」里加入原生样式的 **共享代理网络** 开关，并在通知栏控制中心提供 **个人热点** 磁贴。

> **主分支状态**：`main` 已包含 v1.0.0 之后的未发布改动——磁贴改用厂商原生缩放、三态统一 22 dp、点击过期保护（8 秒）、主页状态自动刷新，以及**可选**的 SystemUI 作用域。下载请以 [Releases](https://github.com/ykl03/ProxyTether/releases/latest) 的 APK 为准；源码与该 APK 不一致时，以上述发布页为准。

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## 界面预览

| 控制中心磁贴 | 系统设置页 | 应用主页 |
|---|---|---|
| ![热点共享磁贴](docs/images/tile-control-center.jpg) | ![共享开关](docs/images/settings-hotspot.jpg) | ![主界面](docs/images/app-main.jpg) |
| 控制中心磁贴（旧版标题为「热点共享」） | 原生样式的共享开关，位于个人热点页 | root 授权、强力清理旧记录、添加磁贴入口 |

<p align="center">
  <img src="docs/images/app-icon.png" width="128" alt="ProxyTether 图标">
</p>

截图取自开发版，仅供入口位置参考；当前版本的主界面与磁贴文案可能不同。个人热点名称与密码已遮盖。

## 定位

**不是代理客户端**，也不内置任何节点、协议或订阅。它只做一件事：

> 把手机已经建立的代理网络，转发给同一台手机热点下的其他设备。

Android 系统本身不会把这类网络转给热点客户端，普通热点走 Android 选定的上游（例如 WLAN 或移动数据）。本模块在 root 权限下，于内核里做 IPv4 分流与转发，让下游真正走上手机的代理链路。

**不针对任何特定代理软件。** 没有写死包名，没有对任何单一客户端做特殊分支；模块读取的是系统向 Android 声明的路由范围，上游必须由 Android 识别为系统隧道；仅提供 HTTP 或 SOCKS 端口、本身未建立系统隧道的应用不适用。

## 已验证的机型与系统

| 项目 | 值 |
|---|---|
| 机型 | iQOO Neo11（PD2520） |
| 系统 | OriginOS 7（Android 17） |
| 验证时固件 | `vivo/PD2520/PD2520:17/CP2A.260605.016_V000L1/261119020159:user/release-keys` |
| root | KernelSU（需给 ProxyTether 本应用授权） |
| Xposed | LSPosed，官方 libxposed API 102.0.0 |

**没有固件指纹限制。** 模块不比对机型或 ROM，任何设备只要满足下列条件就会尝试加载：

- 系统「设置」中存在 vivo 的个人热点页面（`com.vivo.settings.tether.VivoTetherSettings`）与对应偏好控件
- 建议以 Android 17 / OriginOS 7 为起点；低版本及其他固件未验证，可能不兼容
- 具备 root，且系统提供模块所依赖的 `ip rule` / `iptables` 能力

**只有上表机型与系统经过完整实测。** 其他 vivo OriginOS 机型（尤其同代 Android 17 设备）有机会可用，但属于**未验证**：找不到对应控件时不会注入设置开关。热点操作依赖设备的系统行为，不保证在其他固件上可用。

自行尝试前请先只读核对：热点能否切到 LocalOnlyHotspot、`ip -4 rule` 是否可用、`iptables` 的 `comment` 匹配是否支持。**不要**在未知设备上直接对活跃热点启用。

## 快速开始（普通用户，无需构建）

1. 从 [GitHub Releases](https://github.com/ykl03/ProxyTether/releases/latest) 下载已签名的 APK。版本和文件 SHA-256 以对应发布页为准；下表保留首发版本的校验值。

   校验（可选）：

   | 项目 | 值 |
   |---|---|
   | SHA-256 | `B157EF438C6D994A28FBA63AFE1418142B36A1373C435832663AB5E1EF0408C7` |
   | 签名证书 SHA-256 | `015c5669a26eb45719a8147b575a111b1499e37ecc5857ac7862c0679f5294c1` |
   | 包名 / 版本 | `com.proxyTether` / `1.0.0`（versionCode 1） |

   ```powershell
   Get-FileHash .\ProxyTether-v1.0.0.apk -Algorithm SHA256
   ```

2. 安装后，在 **LSPosed 中启用模块**，作用域**至少勾选「设置」**（`com.android.settings`）。另有一个**可选**的「系统界面」（`com.android.systemui`）作用域：勾选并在重新加载系统界面后，即使应用被系统冻结，磁贴也能在关闭后 1.5 秒回到「个人热点」。不勾选不影响开关与转发，只在极少数冻结场景下标签可能停在「热点已关闭」。
3. 打开 ProxyTether，点「申请 Root 授权」并允许；状态栏中的 Root 授权应显示「已授权」。
4. **先连接一个代理网络**（使用系统隧道模式）。
5. 打开 **设置 → 个人热点 → 共享代理网络**，等待状态稳定（不是看瞬间勾选）。
6. 让第二台设备连接热点，验证上网、DNS 与实际出口。

**通知栏磁贴**：在应用内点「添加『个人热点』磁贴」，然后在控制中心确认添加。点一下切换，长按进入「个人热点」设置页。**有代理网络时尝试共享，确认没有时才开启普通热点。** 确认关闭后先显示「热点已关闭」约 1.5 秒，再恢复「个人热点」。OriginOS 冻结应用时，磁贴刷新仍可能延后；如系统允许显示通知，可在通知栏查看完成结果。

> **注意**：同包名、同签名的公开版可以覆盖升级，请先关闭共享并确认无残留。若从改名前的旧开发版迁移，它的包名与 `com.proxyTether` 不同；请退出旧会话并停用旧模块，再单独启用新版，不要同时启用两个模块。

## 行为说明

- **下游只有 IPv4。** 开启共享时会对本次热点接口设置 `disable_ipv6=1`，并安装四向 IPv6 DROP。**手机自身与代理链路的 IPv6 不受影响。**
- **开启共享会重启热点**（先停原热点，再建 LocalOnlyHotspot），已连接设备会短暂断开。
- **不会**切换移动数据、飞行模式或代理客户端；也**不会**修改系统冻结策略。
- 热点由系统持有、规则驻留内核，因此手机把应用冻结后共享仍继续工作；但监控与重连调度仍有应用线程参与，5 秒重连不是硬实时保证。
- 关闭共享不会自动帮你重新打开普通热点（磁贴会按当前状态开启普通热点）。

## 已知限制

- 代理应用向 Android **声明的路由范围 ≠ 它实际代理的范围**。若某个客户端只声明全隧道却只代理部分目标，模块会照它声明的范围转发，其余目标仍可能失败。这不是模块能替你补齐的。
- 分应用代理、只覆盖部分目标的客户端，兼容性必须实测。
- 跨客户端切换（接口名/DNS/网段变化）需要**重新开启**，不做无缝迁移。
- 旧记录卡住时可用「强力清理旧共享记录与规则」；它不是无条件全局 reset，会先核验归属再删除。

更多边界与排障见 [注意事项](docs/注意事项.md)，协议与内核资源见 [接口文档](docs/接口文档.md)。

## 自己构建（可选）

普通用户不需要构建，直接下载 Release 即可。想自行编译需要：

- JDK 17 或更高（`JAVA_HOME`）
- Android SDK，含 `platforms/android-36/android.jar` 与 `build-tools/36.0.0`（`ANDROID_HOME`）
- [libxposed API 102.0.0](https://github.com/libxposed/api) 的 `classes.jar`，放到 `libs/libxposed-api-102.0.0.jar`
- 自己的签名密钥（别名需为 `proxytether`）

```powershell
$env:JAVA_HOME = 'C:\path\to\jdk'
$env:ANDROID_HOME = 'C:\path\to\android-sdk'
$env:PROXYTETHER_KEYSTORE = 'C:\path\to\your.keystore'
$env:PROXYTETHER_KEYSTORE_PASSWORD = 'your-password'

powershell -ExecutionPolicy Bypass -File .\build.ps1 -OutName ProxyTether-local.apk
```

可选：`-Unsigned` 只产出未签名包用于检查，**不可安装**。仓库不包含任何私钥或口令。

公开离线测试见 `backend_lab/`。Neo11 上的开关计时、冻结边界与关闭清理验证见[切换与清理回归](docs/切换与清理回归.md)；这些记录不代表已覆盖所有设备或下游代理出口。

## 安全与责任

本模块需要 **root**，并会在内核中写入路由、iptables 规则。请自行评估风险。

- 未在除上表机型/固件外的设备验证；刷机、换机、升级系统后请先只读核对，再决定是否启用。
- 作者不对数据丢失、流量泄漏、设备异常或服务条款问题负责。
- **请遵守当地法律法规及你使用的服务商条款。**

## 许可

[MIT](LICENSE) —— 最宽松的许可之一：可自由使用、修改、商用、再分发，须保留版权声明与许可声明。项目维护者：[ykl03](https://github.com/ykl03)。

> 注意：`app/src/main/res/drawable-xxxhdpi/` 下的两张 PNG（`launcher_proxy_mask.png`、`tile_inactive_link_mask.png`）是当前用于验证的临时图标素材，其授权尚未确认。正式分发或商用前请替换为自制素材，或补齐来源许可。
