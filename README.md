# loon-plugins

Loon 3.5+ 实用插件集合。

---

## 1. 本地回环（LocalDevVPN 替代）

适用于支持 `[IP Rewrite]` 与 `include-tun` 的 **Loon 3.5.3 (Build 1007+)**，用于替代 LocalDevVPN（适配 SideStore、LiveContainer、StikDebug 等本机开发/侧载工具）。

- **Raw URL（Loon 中复制导入）**：
  ```
  https://raw.githubusercontent.com/7QUcc/loon-plugins/main/LocalDevLoopback.lpx
  ```
- **Loon 一键导入（iOS Safari 打开）**：
  ```
  loon://import?plugin=https%3A%2F%2Fraw.githubusercontent.com%2F7QUcc%2Floon-plugins%2Fmain%2FLocalDevLoopback.lpx
  ```

### 使用说明
1. 导入并启用插件后，**重新开关一次 Loon 主开关**使 TUN 路由生效。
2. 如 SideStore 设置中有 `Connection Config` → `Use Local VPN`，请关闭并将 `Device IP` 设为 `10.7.0.1`。
3. 注意不要升级到已移除 `[IP Rewrite]` 的 Loon 3.5.4+ 版本。

---

## 2. IP 质量检测

适用于 **Loon 3.5.1 (Build 983)+**（采用新版统一 Script 语法与强类型 `[Argument]` 控件），支持**切换节点自动检测推送**与**节点详情手动检测**。

- **Raw URL（Loon 中复制导入）**：
  ```
  https://raw.githubusercontent.com/7QUcc/loon-plugins/main/IPQualityCheck.lpx
  ```
- **Loon 一键导入（iOS Safari 打开）**：
  ```
  loon://import?plugin=https%3A%2F%2Fraw.githubusercontent.com%2F7QUcc%2Floon-plugins%2Fmain%2FIPQualityCheck.lpx
  ```

### 核心功能
- **切换节点自动检测（默认开启）**：通过秒级 Cron 本地比对 `$config.getConfig()` 选中节点状态（无变化时零网络请求），切换策略组或全局代理节点后自动对新节点探测并推送通知（点击通知自动复制 IP）。
- **可视化进度条**：手动检测卡片包含**检测完成度进度条**与**IP 纯净度可视化进度条**及各探针耗时。
- **纯净度与属性**：IPPure + ip-api 双源交叉检测欺诈风险分（0–100）、住宅/机房 IP、原生/广播 IP、位置与 ASN（离线辅以 Loon 本地 GeoIP/ASN 库）。
- **IPv6 与解锁检测**：支持 IPv6 出站检测，以及 ChatGPT、Claude、Gemini、Netflix（区分完整解锁与仅自制剧）、YouTube Premium 解锁状态检测。
- **可选深度风控**：选填免费 [ipapi.is](https://ipapi.is/) Key（1000 次/天）可额外检测 VPN 服务名、Tor、Proxy、Abuser 标记与滥用指数。
